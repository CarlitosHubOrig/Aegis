
import ipaddress
import re

from urllib.parse import urlsplit


class LinkScanner:

    SHORTENERS = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at"
    }

    def invalid(self, reason):

        return {

            "status": "No analizable",

            "domain": "—",

            "protocol": "—",

            "signals": [reason]
        }

    def scan(self, url):

        url = url.strip()

        if not url:

            return self.invalid(
                "Introduce un enlace."
            )

        if len(url) > 8192:

            return self.invalid(
                "El enlace supera la longitud admitida."
            )

        if any(
            character.isspace()
            or ord(character) < 32

            for character in url
        ):

            return self.invalid(
                "La dirección contiene espacios "
                "o caracteres de control."
            )

        if "\\" in url:

            return self.invalid(
                "La dirección contiene barras invertidas "
                "que pueden interpretarse de forma ambigua."
            )

        try:

            parsed = urlsplit(url)

            protocol = parsed.scheme.lower()

            domain = parsed.hostname

            port = parsed.port

        except ValueError:

            return self.invalid(
                "La estructura del enlace no es válida."
            )

        if protocol not in ("http", "https"):

            return self.invalid(
                "Introduce una dirección completa "
                "que comience con HTTP o HTTPS."
            )

        if not domain:

            return self.invalid(
                "No se pudo identificar el destino."
            )

        signals = []

        if "%" in domain or domain.endswith(".."):

            return self.invalid(
                "El dominio presenta un formato ambiguo."
            )

        try:

            ip = ipaddress.ip_address(domain)

        except ValueError:

            ip = None

        if ip is not None:

            normalized = str(ip)

            signals.append(
                "Utiliza una dirección IP directamente, "
                "en lugar de un nombre de dominio."
            )

        else:

            try:

                normalized = domain.rstrip(".").encode(
                    "idna"
                ).decode("ascii").lower()

            except UnicodeError:

                return self.invalid(
                    "No se pudo interpretar el dominio."
                )

            labels = normalized.split(".")

            for label in labels:

                if not re.fullmatch(

                    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",

                    label
                ):

                    return self.invalid(
                        "El dominio contiene etiquetas no válidas."
                    )

            if len(normalized) > 253:

                return self.invalid(
                    "El nombre del dominio es demasiado largo."
                )

            if len(labels) == 1:

                signals.append(
                    "El destino utiliza un nombre "
                    "sin dominio público identificable."
                )

            if not domain.isascii() or any(

                label.startswith("xn--")

                for label in labels
            ):

                signals.append(
                    "El dominio utiliza caracteres internacionales "
                    "o Punycode. Comprueba posibles suplantaciones."
                )

            if normalized in self.SHORTENERS:

                signals.append(
                    "El enlace utiliza un servicio de acortamiento "
                    "y puede ocultar su destino final."
                )

            if len(labels) >= 5:

                signals.append(
                    "El dominio contiene numerosos niveles "
                    "de subdominios."
                )

            if all(

                re.fullmatch(
                    r"(?:[0-9]+|0x[0-9a-f]+)", label
                )

                for label in labels
            ):

                signals.append(
                    "El destino tiene un formato numérico "
                    "que podría interpretarse como una dirección IP."
                )

        if protocol == "http":

            signals.append(
                "Utiliza HTTP en lugar de HTTPS."
            )

        if parsed.username is not None:

            signals.append(
                "Contiene información de usuario antes del dominio. "
                "Esto puede dificultar la identificación "
                "del destino verdadero."
            )

        expected_port = (

            443 if protocol == "https" else 80
        )

        if port is not None and port != expected_port:

            signals.append(
                f"Utiliza un puerto no habitual: {port}."
            )

        if len(url) > 250:

            signals.append(
                "El enlace es especialmente largo. "
                "Conviene revisar su destino."
            )

        if signals:

            status = "Revisar"

        else:

            status = "Sin avisos"

        return {

            "status": status,

            "domain": normalized,

            "protocol": protocol.upper(),

            "signals": signals
        }
