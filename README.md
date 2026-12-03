# KAROS Pro 3.0

KAROS, izinli varlıklar için pasif ve düşük etkili güvenlik görünürlüğü sağlayan,
menülü bir Python aracıdır.

## Özellikler

- DNS çözümleme ve ters DNS denemesi
- TLS sertifikası, protokol ve şifre paketi bilgisi
- HTTP güvenlik başlıklarının kontrolü
- `robots.txt` ve `security.txt` kontrolü
- Genel IP adresleri için yaklaşık ağ/konum bilgisi
- Yerel sistem bilgisi
- JSON rapor kaydetme ve yükleme
- Harici Python paketi gerektirmeyen mimari
- Temel birim testleri

## Gereksinimler

Python 3.10 veya üzeri. Harici paket gerekmez.

## Çalıştırma

```bash
python -m karos
```

## Test

Proje ana dizininde:

```bash
python -m unittest discover -s tests -v
```

## Güvenli kullanım

Domain denetimi yalnızca size ait veya denetlemek için açıkça yetkilendirildiğiniz
alan adlarında kullanılmalıdır. Araç parola deneme, exploit, izinsiz port taraması,
gizli hesap eşleştirme veya kişisel veri toplama işlevleri içermez.

Otomatik bulgular kesin güvenlik hükmü değildir. Eksik bir HTTP başlığı tek başına
güvenlik açığı bulunduğunu göstermez; sonuçlar uzman tarafından doğrulanmalıdır.
