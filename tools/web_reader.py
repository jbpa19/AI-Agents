import ipaddress
import socket
import urllib3

from bs4 import BeautifulSoup
from urllib.parse import urlparse
from interfaces.web_authorization import (
    AuditStage, WebAuthorization, WebPermission, require_web_permission,
)


def _resolve_safe_target(
    url: str, *, authorization: WebAuthorization | None = None,
):
    """
    Valida la URL, resuelve el dominio una sola vez
    y devuelve una IP pública para conectar directamente.
    """

    require_web_permission(
        authorization, WebPermission.READ, stage=AuditStage.DNS_READER
    )

    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            return None

        expected_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port or expected_port

        if port != expected_port:
            return None

        hostname = (
            parsed.hostname
            .encode("idna")
            .decode("ascii")
            .lower()
            .rstrip(".")
        )

        if hostname in ("localhost",):
            return None

        if hostname.endswith((".local", ".localhost")):
            return None

        # Este lector acepta dominios, no IP literales.
        try:
            ipaddress.ip_address(hostname)
            return None
        except ValueError:
            pass

        # Resolver el dominio una sola vez.
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP
        )

        public_ips = []

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return None

            if ip not in public_ips:
                public_ips.append(ip)

        if not public_ips:
            return None

        # Preferir IPv4 para mayor compatibilidad.
        public_ips.sort(
            key=lambda ip: (ip.version != 4)
        )

        return parsed, hostname, port, str(public_ips[0])

    except (ValueError, OSError, UnicodeError):
        return None

    except Exception:
        return None


def is_safe_url(
    url: str, *, authorization: WebAuthorization | None = None,
) -> bool:
    """Comprueba si una URL tiene un destino público permitido."""

    return _resolve_safe_target(url, authorization=authorization) is not None


def read_webpage(
    url: str, max_chars: int = 8000, *,
    authorization: WebAuthorization | None = None,
):
    """Descarga una página HTML usando una IP previamente validada."""

    target = _resolve_safe_target(url, authorization=authorization)

    if target is None:
        return {
            "success": False,
            "url": url,
            "content": "URL rechazada por razones de seguridad."
        }

    parsed, hostname, port, pinned_ip = target

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    headers = {
        "Host": hostname,
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) "
            "AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Encoding": "gzip, deflate"
    }

    max_download = 2 * 1024 * 1024

    pool = None
    response = None

    # Recheck after DNS resolution, before constructing the HTTP transport.
    require_web_permission(
        authorization, WebPermission.READ, stage=AuditStage.HTTP_READER
    )

    try:
        timeout = urllib3.Timeout(
            connect=5,
            read=15
        )

        if parsed.scheme == "https":

            pool = urllib3.HTTPSConnectionPool(
                host=pinned_ip,
                port=port,
                timeout=timeout,
                maxsize=1,
                retries=False,
                cert_reqs="CERT_REQUIRED",
                server_hostname=hostname,
                assert_hostname=hostname
            )

        else:

            pool = urllib3.HTTPConnectionPool(
                host=pinned_ip,
                port=port,
                timeout=timeout,
                maxsize=1,
                retries=False
            )

        response = pool.request(
            "GET",
            path,
            headers=headers,
            redirect=False,
            retries=False,
            assert_same_host=False,
            preload_content=False
        )

        # Bloquear cualquier redirección.
        if 300 <= response.status < 400:
            return {
                "success": False,
                "url": url,
                "content": "Redirección bloqueada por seguridad."
            }

        if response.status >= 400:
            return {
                "success": False,
                "url": url,
                "content": f"Error HTTP del servidor: {response.status}"
            }

        content_type = response.headers.get(
            "Content-Type", ""
        ).lower()

        if "text/html" not in content_type:
            return {
                "success": False,
                "url": url,
                "content": "La dirección no contiene una página HTML."
            }

        content_length = response.headers.get("Content-Length")

        if content_length:
            try:
                if int(content_length) > max_download:
                    return {
                        "success": False,
                        "url": url,
                        "content": "La página supera el límite de descarga de 2 MB."
                    }
            except ValueError:
                return {
                    "success": False,
                    "url": url,
                    "content": "Cabecera Content-Length no válida."
                }

        downloaded = bytearray()

        for chunk in response.stream(
            8192,
            decode_content=True
        ):

            if not chunk:
                continue

            downloaded.extend(chunk)

            if len(downloaded) > max_download:
                return {
                    "success": False,
                    "url": url,
                    "content": "La página supera el límite de descarga de 2 MB."
                }

        soup = BeautifulSoup(
            bytes(downloaded),
            "html.parser"
        )

        for element in soup([
            "script",
            "style",
            "nav",
            "footer",
            "header",
            "noscript",
            "aside"
        ]):
            element.decompose()

        title = (
            soup.title.get_text(strip=True)
            if soup.title else "Sin título"
        )

        main_content = (
            soup.find("main")
            or soup.find("article")
            or soup.body
        )

        if main_content is None:
            return {
                "success": False,
                "url": url,
                "content": "No se encontró contenido legible."
            }

        text = main_content.get_text(
            separator=" ",
            strip=True
        )

        text = " ".join(text.split())

        if not text:
            return {
                "success": False,
                "url": url,
                "content": "La página no contiene texto legible."
            }

        return {
            "success": True,
            "url": url,
            "title": title,
            "content": text[:max_chars],
            "characters": len(text)
        }

    except urllib3.exceptions.HTTPError as error:
        return {
            "success": False,
            "url": url,
            "content": f"Error de conexión: {error}"
        }

    except Exception as error:
        return {
            "success": False,
            "url": url,
            "content": f"Error al procesar la página: {error}"
        }

    finally:

        if response is not None:
            response.close()

        if pool is not None:
            pool.close()


if __name__ == "__main__":
    raise SystemExit("Use python main.py research --topic TOPIC --allow-web")
