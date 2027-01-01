"""Aceptación local de los términos antes de activar los monitores."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from core.version import APP_ID, VERSION_LABEL

TERMS_FILE = Path(__file__).resolve().parents[1] / "docs" / "TERMINOS.txt"

def default_record():
    return Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "Atlas" / "terms_acceptance.json"

class TermsAcceptance:
    def __init__(self, document=None, record=None):
        self.document = Path(document) if document is not None else TERMS_FILE
        self.record = Path(record) if record is not None else default_record()
        data = self.document.read_bytes()
        self.text = data.decode("utf-8")
        if not self.text.strip():
            raise ValueError("El documento de términos está vacío.")
        self.sha256 = hashlib.sha256(data).hexdigest()

    def is_accepted(self):
        try:
            saved = json.loads(self.record.read_text(encoding="utf-8"))
            if not isinstance(saved, dict):
                return False
            timestamp = datetime.fromisoformat(saved.get("accepted_at_utc", ""))
            return (saved.get("app_id") == APP_ID and saved.get("accepted") is True
                    and saved.get("terms_sha256") == self.sha256
                    and timestamp.tzinfo is not None)
        except (OSError, ValueError, TypeError):
            return False

    def accept(self):
        data = {
            "app_id": APP_ID, "app_version": VERSION_LABEL, "accepted": True,
            "terms_sha256": self.sha256,
            "accepted_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        self.record.parent.mkdir(parents=True, exist_ok=True)
        temp = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                             dir=self.record.parent, delete=False) as f:
                temp = Path(f.name)
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.record)
            if not self.is_accepted():
                raise OSError("No se pudo confirmar la aceptación.")
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

def require_acceptance(store, prompt):
    """No registra aceptación si no se pulsa explícitamente Aceptar."""
    if store.is_accepted():
        return True
    if not prompt(store.text):
        return False
    store.accept()
    return True
