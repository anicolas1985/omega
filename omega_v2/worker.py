"""Puente de compatibilidad hacia omega.worker."""
import runpy

if __name__ == "__main__":
    runpy.run_module("omega.worker", run_name="__main__", alter_sys=True)
