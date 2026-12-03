import os
from . import __version__

class UI:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"
    C = "\033[96m"; W = "\033[97m"; D = "\033[90m"; B = "\033[1m"; E = "\033[0m"

    @staticmethod
    def clear():
        os.system("cls" if os.name == "nt" else "clear")

    @classmethod
    def banner(cls):
        cls.clear()
        print(cls.R + cls.B + r"""
██╗  ██╗ █████╗ ██████╗  ██████╗ ███████╗
██║ ██╔╝██╔══██╗██╔══██╗██╔═══██╗██╔════╝
█████╔╝ ███████║██████╔╝██║   ██║███████╗
██╔═██╗ ██╔══██║██╔══██╗██║   ██║╚════██║
██║  ██╗██║  ██║██║  ██║╚██████╔╝███████║
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝
""" + cls.E)
        print(cls.D + "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(cls.C + cls.B + f"       KAROS PRO  v{__version__}  |  INTELLIGENCE")
        print(cls.D + "  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" + cls.E)
        print(cls.Y + "  PASSIVE AUDIT • AUTHORIZED ASSETS • JSON REPORTS" + cls.E)

    @classmethod
    def title(cls, text):
        print("\n" + cls.C + cls.B + f"  ◈ {text}" + cls.E)
        print(cls.D + "  " + "─" * (len(text) + 4) + cls.E)

    @classmethod
    def ok(cls, text): print(cls.G + "  [+] " + cls.E + str(text))
    @classmethod
    def warn(cls, text): print(cls.Y + "  [!] " + cls.E + str(text))
    @classmethod
    def fail(cls, text): print(cls.R + "  [x] " + cls.E + str(text))
    @staticmethod
    def pause():
        input("\n  Devam etmek için Enter...")
