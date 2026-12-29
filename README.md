# SiteDrop

Puts a website folder online on a fresh Ubuntu or Debian server.

Enter the server's IP and root password, choose the website folder and click Deploy. Static builds and Node.js apps both work. A domain is optional and adds HTTPS.

## Build

Needs Go 1.26 or newer.

    go mod tidy
    go build -trimpath -ldflags "-s -w -H windowsgui" -o SiteDrop.exe .

## On the server

Everything lives in `/srv/sitedrop`:

- `releases` holds the last 3 versions, and `current` points at the live one.
- `data` is kept between deploys. Node apps get its path in `DATA_DIR`.
- Caddy serves the site (`/etc/caddy/Caddyfile`). Node apps run as the `sitedrop-app` service.

## License

MIT, see [LICENSE](LICENSE).
