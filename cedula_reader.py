from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Iterable
from io import BytesIO

from PIL import Image, ImageTk


SCARD_SCOPE_USER = 0
SCARD_SHARE_SHARED = 2
SCARD_PROTOCOL_T0 = 1
SCARD_PROTOCOL_T1 = 2
SCARD_LEAVE_CARD = 0
SCARD_S_SUCCESS = 0

IAS_AID = bytes.fromhex("A00000001840000001634200")

LABELS = {
    "5F01": "Número de documento",
    "5F02": "Primer apellido",
    "5F03": "Segundo apellido",
    "5F04": "Nombres",
    "5F05": "Nacionalidad",
    "5F06": "Fecha de nacimiento",
    "5F07": "Lugar de nacimiento",
    "5F08": "Fecha de expedición",
    "5F09": "Fecha de vencimiento",
    "5F0A": "Observaciones",
    "5F0B": "MRZ",
}


class CardError(RuntimeError):
    pass


class SCARD_IO_REQUEST(ctypes.Structure):
    _fields_ = [("dwProtocol", wintypes.DWORD), ("cbPciLength", wintypes.DWORD)]


@dataclass(frozen=True)
class Tlv:
    tag: str
    value: bytes


@dataclass(frozen=True)
class CedulaData:
    fields: dict[str, str]
    photo: bytes


def parse_tlv(data: bytes) -> list[Tlv]:
    result: list[Tlv] = []
    pos = 0
    while pos < len(data):
        tag_start = pos
        pos += 1
        if data[tag_start] & 0x1F == 0x1F:
            while pos < len(data):
                current = data[pos]
                pos += 1
                if not current & 0x80:
                    break
        if pos >= len(data):
            break
        first_length = data[pos]
        pos += 1
        if first_length & 0x80:
            count = first_length & 0x7F
            if not count or count > 4 or pos + count > len(data):
                break
            length = int.from_bytes(data[pos : pos + count], "big")
            pos += count
        else:
            length = first_length
        if pos + length > len(data):
            break
        result.append(Tlv(data[tag_start : pos - (1 if first_length < 0x80 else 1 + (first_length & 0x7F))].hex().upper(), data[pos : pos + length]))
        pos += length
    return result


class Pcsc:
    def __init__(self) -> None:
        if not hasattr(ctypes, "WinDLL"):
            raise CardError("Este programa requiere Windows.")
        self.dll = ctypes.WinDLL("winscard.dll")
        self.context = ctypes.c_size_t()
        result = self.dll.SCardEstablishContext(
            SCARD_SCOPE_USER, None, None, ctypes.byref(self.context)
        )
        self._check(result, "iniciar PC/SC")

    @staticmethod
    def _check(result: int, operation: str) -> None:
        if result != SCARD_S_SUCCESS:
            code = ctypes.c_uint32(result).value
            raise CardError(f"No se pudo {operation} (PC/SC 0x{code:08X}).")

    def readers(self) -> list[str]:
        size = wintypes.DWORD()
        result = self.dll.SCardListReadersW(self.context, None, None, ctypes.byref(size))
        self._check(result, "consultar los lectores")
        buffer = ctypes.create_unicode_buffer(size.value)
        result = self.dll.SCardListReadersW(
            self.context, None, buffer, ctypes.byref(size)
        )
        self._check(result, "listar los lectores")
        return [name for name in buffer[: size.value].split("\0") if name]

    def connect(self, reader: str) -> "CardConnection":
        handle = ctypes.c_size_t()
        protocol = wintypes.DWORD()
        result = self.dll.SCardConnectW(
            self.context,
            reader,
            SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
            ctypes.byref(handle),
            ctypes.byref(protocol),
        )
        self._check(result, f"conectar con {reader}")
        return CardConnection(self.dll, handle, protocol.value, reader)

    def close(self) -> None:
        if self.context.value:
            self.dll.SCardReleaseContext(self.context)
            self.context = ctypes.c_size_t()


class CardConnection:
    def __init__(self, dll, handle, protocol: int, reader: str) -> None:
        self.dll = dll
        self.handle = handle
        self.protocol = protocol
        self.reader = reader

    def transmit(self, command: bytes) -> tuple[bytes, int]:
        data, status = self._transmit_once(command)
        # ISO 7816: 61xx indica que hay xx bytes disponibles mediante GET RESPONSE.
        while status >> 8 == 0x61:
            expected = status & 0xFF
            more, status = self._transmit_once(bytes((0x00, 0xC0, 0x00, 0x00, expected)))
            data += more
        # 6Cxx indica el Le correcto para repetir el comando.
        if status >> 8 == 0x6C and len(command) >= 5:
            corrected = command[:-1] + bytes((status & 0xFF,))
            return self.transmit(corrected)
        return data, status

    def _transmit_once(self, command: bytes) -> tuple[bytes, int]:
        request = SCARD_IO_REQUEST(self.protocol, ctypes.sizeof(SCARD_IO_REQUEST))
        send = (ctypes.c_ubyte * len(command)).from_buffer_copy(command)
        receive = (ctypes.c_ubyte * 65538)()
        receive_length = wintypes.DWORD(len(receive))
        result = self.dll.SCardTransmit(
            self.handle,
            ctypes.byref(request),
            send,
            len(command),
            None,
            receive,
            ctypes.byref(receive_length),
        )
        Pcsc._check(result, "comunicarse con la cédula")
        response = bytes(receive[: receive_length.value])
        if len(response) < 2:
            raise CardError("La tarjeta devolvió una respuesta incompleta.")
        return response[:-2], int.from_bytes(response[-2:], "big")

    def close(self) -> None:
        if self.handle.value:
            self.dll.SCardDisconnect(self.handle, SCARD_LEAVE_CARD)
            self.handle = ctypes.c_size_t()


def apdu(cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> bytes:
    command = bytes((cla, ins, p1, p2))
    if data:
        command += bytes((len(data),)) + data
    if le is not None:
        command += bytes((le & 0xFF,))
    return command


def require_ok(response: tuple[bytes, int], operation: str) -> bytes:
    data, status = response
    if status != 0x9000:
        raise CardError(f"No se pudo {operation} (SW={status:04X}).")
    return data


def file_size(fci: bytes) -> int:
    for outer in parse_tlv(fci):
        for inner in parse_tlv(outer.value):
            if inner.tag in ("80", "81") and 0 < len(inner.value) <= 4:
                return int.from_bytes(inner.value, "big")
    if len(fci) >= 6 and fci[0] == 0x6F and fci[2] == 0x81:
        return int.from_bytes(fci[4:6], "big")
    raise CardError("La cédula devolvió un tamaño de archivo desconocido.")


def read_file(card: CardConnection, file_id: int) -> bytes:
    selected = require_ok(
        card.transmit(apdu(0, 0xA4, 0, 0, file_id.to_bytes(2, "big"), 0)),
        f"seleccionar el archivo {file_id:04X}",
    )
    size = file_size(selected)
    if not 0 < size <= 65535:
        raise CardError(f"Tamaño inválido en el archivo {file_id:04X}.")
    output = bytearray()
    while len(output) < size:
        count = min(255, size - len(output))
        offset = len(output)
        block = require_ok(
            card.transmit(apdu(0, 0xB0, offset >> 8, offset & 0xFF, le=count)),
            f"leer el archivo {file_id:04X}",
        )
        if not block:
            raise CardError("La cédula devolvió un bloque vacío.")
        output.extend(block)
    return bytes(output)


def clean_text(value: bytes) -> str:
    return value.decode("latin-1", errors="replace").replace("\0", " ").strip()


def add_fields(fields: dict[str, str], file_id: int, content: bytes) -> None:
    values = parse_tlv(content)
    if not values:
        text = clean_text(content)
        if text:
            fields[f"Archivo {file_id:04X}"] = text
        return
    for item in values:
        text = clean_text(item.value)
        if text:
            fields[LABELS.get(item.tag, f"Dato {item.tag}")] = text


def extract_jpeg(content: bytes) -> bytes:
    candidates: Iterable[bytes] = (
        [item.value for item in parse_tlv(content) if item.tag == "3F01"] or [content]
    )
    for candidate in candidates:
        start = candidate.find(b"\xFF\xD8")
        end = candidate.find(b"\xFF\xD9", start + 2)
        if start >= 0 and end >= 0:
            return candidate[start : end + 2]
    raise CardError("La cédula no devolvió una foto JPEG válida.")


def read_cedula() -> CedulaData:
    pcsc = Pcsc()
    errors: list[str] = []
    try:
        readers = pcsc.readers()
        if not readers:
            raise CardError("No se encontró ningún lector PC/SC.")
        for reader in readers:
            card: CardConnection | None = None
            try:
                card = pcsc.connect(reader)
                require_ok(
                    card.transmit(apdu(0, 0xA4, 4, 0, IAS_AID, 0)),
                    "seleccionar la aplicación IAS",
                )
                fields = {"Lector": reader}
                add_fields(fields, 0x7001, read_file(card, 0x7001))
                add_fields(fields, 0x7002, read_file(card, 0x7002))
                try:
                    add_fields(fields, 0x700B, read_file(card, 0x700B))
                except CardError:
                    pass
                photo = extract_jpeg(read_file(card, 0x7004))
                return CedulaData(fields, photo)
            except CardError as exc:
                errors.append(f"{reader}: {exc}")
            finally:
                if card:
                    card.close()
        raise CardError("Inserte correctamente la cédula en el ACR39U y vuelva a intentar.\n\n" + "\n".join(errors))
    finally:
        pcsc.close()


class CedulaApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Lector de Cédula Uruguaya — Python")
        self.geometry("880x560")
        self.minsize(760, 480)
        self.photo_bytes = b""
        self.photo_image: ImageTk.PhotoImage | None = None

        toolbar = ttk.Frame(self, padding=10)
        toolbar.pack(fill=tk.X)
        self.read_button = ttk.Button(toolbar, text="Leer cédula", command=self.read_card)
        self.read_button.pack(side=tk.LEFT)
        self.save_button = ttk.Button(toolbar, text="Guardar foto…", command=self.save_photo, state=tk.DISABLED)
        self.save_button.pack(side=tk.LEFT, padx=8)
        self.status = ttk.Label(toolbar, text="Inserte la cédula en el lector.")
        self.status.pack(side=tk.LEFT, padx=8)

        pane = ttk.Panedwindow(self, orient=tk.HORIZONTAL)
        pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        text_frame = ttk.Frame(pane)
        image_frame = ttk.Frame(pane, width=320)
        pane.add(text_frame, weight=3)
        pane.add(image_frame, weight=2)
        self.text = tk.Text(text_frame, wrap=tk.WORD, font=("Consolas", 11), state=tk.DISABLED)
        scrollbar = ttk.Scrollbar(text_frame, command=self.text.yview)
        self.text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.text.pack(fill=tk.BOTH, expand=True)
        self.photo_label = ttk.Label(image_frame, text="Sin foto", anchor=tk.CENTER)
        self.photo_label.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

    def read_card(self) -> None:
        self.read_button.configure(state=tk.DISABLED)
        self.save_button.configure(state=tk.DISABLED)
        self.status.configure(text="Leyendo… No retire la cédula.")
        self.update_idletasks()
        try:
            result = read_cedula()
            display = "\n\n".join(f"{name}:\n{value}" for name, value in result.fields.items())
            self.text.configure(state=tk.NORMAL)
            self.text.delete("1.0", tk.END)
            self.text.insert("1.0", display)
            self.text.configure(state=tk.DISABLED)
            self.photo_bytes = result.photo
            image = Image.open(BytesIO(result.photo))
            resampling = getattr(Image, "Resampling", Image)
            image.thumbnail((300, 400), resampling.LANCZOS)
            self.photo_image = ImageTk.PhotoImage(image)
            self.photo_label.configure(image=self.photo_image, text="")
            self.save_button.configure(state=tk.NORMAL)
            self.status.configure(text="Lectura finalizada.")
        except Exception as exc:
            self.status.configure(text="No se pudo leer la cédula.")
            messagebox.showerror("Error de lectura", str(exc), parent=self)
        finally:
            self.read_button.configure(state=tk.NORMAL)

    def save_photo(self) -> None:
        filename = filedialog.asksaveasfilename(
            parent=self,
            title="Guardar foto",
            initialfile="foto-cedula.jpg",
            defaultextension=".jpg",
            filetypes=[("Imagen JPEG", "*.jpg *.jpeg")],
        )
        if filename:
            Path(filename).write_bytes(self.photo_bytes)
            self.status.configure(text=f"Foto guardada en {filename}")


def diagnostic() -> int:
    try:
        result = read_cedula()
        print("Lectura correcta")
        print(f"Campos obtenidos: {len(result.fields)}")
        print(f"Foto JPEG: {len(result.photo)} bytes")
        return 0
    except Exception as exc:
        print(f"Diagnóstico fallido: {exc}")
        return 1


if __name__ == "__main__":
    import sys
    if "--diagnostico" in sys.argv:
        raise SystemExit(diagnostic())
    CedulaApp().mainloop()
