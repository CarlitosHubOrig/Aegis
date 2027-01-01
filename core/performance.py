"""Medición local del proceso principal; no representa procesos auxiliares."""
from dataclasses import dataclass
import psutil

@dataclass(frozen=True)
class Usage:
    cpu: float
    memory_mib: float

def normalize_cpu(percent, logical_cores):
    return max(0.0, float(percent)) / max(1, logical_cores or 1)

class PerformanceSampler:
    def __init__(self):
        self.process = psutil.Process()
        self.cores = psutil.cpu_count()
        self.process.cpu_percent(interval=None)

    def sample(self):
        return Usage(normalize_cpu(self.process.cpu_percent(interval=None), self.cores),
                     self.process.memory_info().rss / (1024 ** 2))
