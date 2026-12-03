import json
from pathlib import Path
from .core import (KarosError, audit_domain, ip_intel, local_info,
                   save_report, load_report, summarize)
from .ui import UI

class App:
    def __init__(self):
        self.last_report = None

    def domain_menu(self):
        UI.title("YETKİLİ DOMAIN DENETİMİ")
        print("  Bu modül yalnızca sahibi olduğunuz veya yazılı izin aldığınız")
        print("  alan adlarında pasif kontroller gerçekleştirir.")
        confirm = input("\n  Yetkili olduğunuzu onaylıyor musunuz? (e/h): ").strip().lower()
        if confirm not in ("e", "evet"):
            UI.warn("İşlem iptal edildi.")
            return
        domain = input("  Domain: ").strip()
        UI.warn("Kontroller başlatılıyor; hedefe yoğun trafik gönderilmez.")
        report = audit_domain(domain, authorized=True)
        self.last_report = report
        result = summarize(report)
        UI.title("DENETİM ÖZETİ")
        UI.ok(f"Domain: {result['domain']}")
        UI.ok(f"DNS adres sayısı: {result['resolved_addresses']}")
        UI.ok(f"TLS doğrulaması: {'Başarılı' if result['tls_verified'] else 'Başarısız / kontrol edilemedi'}")
        UI.ok(f"HTTP durumu: {result['http_status']}")
        if result["missing_security_headers"]:
            UI.warn("Eksik başlıklar: " + ", ".join(result["missing_security_headers"]))
        else:
            UI.ok("Kontrol edilen güvenlik başlıkları mevcut.")
        UI.ok(f"robots.txt: {'Var' if result['robots_available'] else 'Yok / erişilemedi'}")
        UI.ok(f"security.txt: {'Var' if result['security_txt_available'] else 'Yok / erişilemedi'}")
        print("\n  Not: Eksik bir başlık tek başına açık bulunduğunu kanıtlamaz.")

    def ip_menu(self):
        UI.title("GENEL IP İSTİHBARATI")
        value = input("  Public IP: ").strip()
        from .core import validate_public_ip
        ip = validate_public_ip(value)
        result = ip_intel(ip)
        if result.get("error"):
            UI.fail(result["error"])
        else:
            for key, value in result.items():
                if key != "query" and value is not None:
                    UI.ok(f"{key}: {value}")

    def system_menu(self):
        UI.title("YEREL SİSTEM")
        for key, value in local_info().items():
            UI.ok(f"{key}: {value}")

    def export_menu(self):
        UI.title("RAPOR DIŞA AKTAR")
        if not self.last_report:
            UI.warn("Önce bir domain denetimi yapın veya rapor yükleyin.")
            return
        name = input("  Dosya adı [karos-report.json]: ").strip() or "karos-report.json"
        path = save_report(self.last_report, name)
        UI.ok(f"Kaydedildi: {path}")

    def import_menu(self):
        UI.title("RAPOR YÜKLE")
        name = input("  JSON rapor yolu: ").strip()
        self.last_report = load_report(name)
        UI.ok("Rapor yüklendi.")
        print(json.dumps(summarize(self.last_report), ensure_ascii=False, indent=2))

    def help_menu(self):
        UI.title("KAROS PRO HAKKINDA")
        print("  1. Domain denetimi: DNS, TLS, HTTP başlıkları, robots.txt, security.txt")
        print("  2. IP istihbaratı: genel IP için yaklaşık ağ/konum bilgileri")
        print("  3. Yerel sistem: çalışma ortamı bilgileri")
        print("  4. JSON rapor: son denetimi dışa aktar")
        print("  5. Rapor yükle: önceki KAROS raporunu aç")
        print("\n  Kapsam dışı: parola denemeleri, gizli hesap eşleştirme,")
        print("  kişisel veri toplama, izinsiz port taraması veya exploit çalıştırma.")

    def run(self):
        while True:
            UI.banner()
            print("""
  ┌──────────────────────────────────────────────────────┐
  │                    MAIN CONTROL                       │
  ├──────────────────────────────────────────────────────┤
  │  [1] Domain Security Audit                            │
  │  [2] Public IP Intelligence                           │
  │  [3] Local System Information                         │
  │  [4] Export Last Report (JSON)                        │
  │  [5] Import KAROS Report                              │
  │  [6] Help & About                                     │
  │  [0] Exit                                             │
  └──────────────────────────────────────────────────────┘
""")
            choice = input("  KAROS / ").strip()
            try:
                if choice == "1": self.domain_menu()
                elif choice == "2": self.ip_menu()
                elif choice == "3": self.system_menu()
                elif choice == "4": self.export_menu()
                elif choice == "5": self.import_menu()
                elif choice == "6": self.help_menu()
                elif choice == "0":
                    print("\n  KAROS oturumu kapatıldı.")
                    break
                else: UI.warn("Geçersiz seçim.")
            except KarosError as exc:
                UI.fail(exc)
            except KeyboardInterrupt:
                UI.warn("İşlem durduruldu.")
            except Exception as exc:
                UI.fail(f"Beklenmeyen hata: {exc}")
            UI.pause()

def main():
    try:
        App().run()
    except (KeyboardInterrupt, EOFError):
        print("\nKAROS kapatıldı.")

if __name__ == "__main__":
    main()
