# htmx (vendored)

One file, served by the application and trusted pages from their own origin. No CDN at run time.

- Version: 2.0.11 (`dist/htmx.min.js` from the `htmx.org` npm package)
- Licence: 0BSD
- SHA-384 (base64, as used for Subresource Integrity): `2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg`
- Check: `openssl dgst -sha384 -binary third_party/htmx/htmx.min.js | openssl base64 -A`

Images copy this file into each UI package at build time; it is never edited.
