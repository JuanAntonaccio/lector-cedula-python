# Lector de Cédula Uruguaya en Python

Aplicación Python para Windows que lee los datos públicos y la foto JPEG del chip de contacto mediante PC/SC. Usa `ctypes` con `WinSCard`; la única dependencia es Pillow para mostrar la fotografía.

## Uso

1. Conecte el lector ACR39U e inserte la cédula.
2. Ejecute `iniciar.bat` (la primera vez instalará Pillow automáticamente).
3. Presione **Leer cédula**.

El programa no solicita el PIN, no lee imágenes de huellas y no transmite información por Internet.

Diagnóstico sin imprimir datos personales:

```powershell
python .\cedula_reader.py --diagnostico
```
