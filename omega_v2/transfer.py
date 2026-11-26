"""Puente de compatibilidad hacia omega.transfer."""
import runpy

if __name__ == "__main__":
    runpy.run_module("omega.transfer", run_name="__main__", alter_sys=True)
