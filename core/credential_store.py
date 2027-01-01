"""Credenciales de Aegis en el Administrador de credenciales del usuario Windows."""
import re

TARGETS = {
    "VirusTotal": "Aegis/Reputation/VirusTotal",
    "AbuseIPDB": "Aegis/Reputation/AbuseIPDB",
}

class CredentialError(Exception):
    pass

def valid_key(key):
    return isinstance(key, str) and bool(re.fullmatch(r"[!-~]{1,512}", key))

class CredentialStore:
    def __init__(self, backend=None):
        if backend is None:
            try:
                import win32cred as backend
            except (ImportError, OSError):
                pass
        self.backend = backend

    def _target(self, provider):
        if provider not in TARGETS:
            raise CredentialError("Proveedor no disponible.")
        if self.backend is None:
            raise CredentialError("El almacenamiento de credenciales de Windows no está disponible.")
        return TARGETS[provider]

    @staticmethod
    def _not_found(error):
        return getattr(error, "winerror", None) == 1168 or (error.args and error.args[0] == 1168)

    @staticmethod
    def _safe_error(error):
        # Nunca mostrar repr(error) ni argumentos que podrían contener secretos.
        code = getattr(error, "winerror", None)
        if type(code) is not int and error.args and type(error.args[0]) is int:
            code = error.args[0]
        if type(code) is int:
            return f" (código Windows {code})"
        if isinstance(error, TypeError):
            return " (formato de credencial incompatible)"
        return ""

    def read(self, provider):
        target = self._target(provider)
        try:
            value = self.backend.CredRead(target, self.backend.CRED_TYPE_GENERIC, 0)["CredentialBlob"]
            key = value if isinstance(value, str) else bytes(value).decode("utf-16-le")
            if not valid_key(key):
                raise ValueError()
            return key
        except Exception as error:
            if self._not_found(error):
                return None
            raise CredentialError("No se pudo leer la clave guardada en Windows" + self._safe_error(error) + ".") from None

    def save(self, provider, key):
        target = self._target(provider)
        if not valid_key(key):
            raise CredentialError("Introduce una clave API sin espacios.")
        try:
            self.backend.CredWrite({
                "Type": self.backend.CRED_TYPE_GENERIC,
                "TargetName": target,
                # CredWrite de pywin32 recibe Unicode; CredRead devuelve bytes UTF-16LE.
                "CredentialBlob": key,
                "Persist": self.backend.CRED_PERSIST_LOCAL_MACHINE,
                "UserName": provider,
                "Comment": "Clave API de reputación de Aegis",
            }, 0)
        except Exception as error:
            raise CredentialError("Windows no pudo guardar la clave" + self._safe_error(error) + ".") from None
        if self.read(provider) != key:
            raise CredentialError("No se pudo comprobar que la clave quedó guardada.")

    def delete(self, provider):
        target = self._target(provider)
        try:
            self.backend.CredDelete(target, self.backend.CRED_TYPE_GENERIC, 0)
        except Exception as error:
            if not self._not_found(error):
                raise CredentialError("Windows no pudo eliminar la clave" + self._safe_error(error) + ".") from None
        if self.read(provider) is not None:
            raise CredentialError("No se pudo confirmar que la clave se eliminó.")
