# QR scanner feature

- Upload a QR-code image or scan with the browser camera.
- jsQR decodes the image in the browser; the QR image is not uploaded to Flask.
- The decoded content is displayed as text. It is never automatically opened or executed.
- HTTP/HTTPS destinations can be copied into the existing URL analyzer for explicit scanning.
- The jsQR library is loaded from jsDelivr, so internet access is required for QR decoding.
- Camera access requires user permission; localhost is treated as a secure context by modern browsers.
