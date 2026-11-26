"""Puente de compatibilidad hacia omega.api."""
import runpy

if __name__ == "__main__":
    runpy.run_module("omega.api", run_name="__main__", alter_sys=True)
