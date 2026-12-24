# Hissa qo‘shish

Python 3.10 yoki yangiroq versiyada virtual muhit yarating. `python -m pip install -e ".[dev,pdf,workspace,quality]"` bilan barcha mahalliy tekshiruv vositalarini o‘rnating.

- Yangi qoidani mavjud modul va finding modeliga ulang. Dalil, status, severity, confidence va tavsiya uchun ijobiy hamda salbiy fixture yozing.
- Import formatining manbasi va qamrovini hujjatlashtiring. Raw payload, header, token va credentiallarni workspace bazasiga qo‘shmang.
- Workspace migratsiyasini model o‘zgarishi bilan birga yarating va yangi SQLite bazasida tekshiring.
- [TESTING](TESTING.md) dagi testlarni ishlating, [CHANGELOG](CHANGELOG.md) va [PENDING](PENDING.md) ni yangilang.
- Tarmoq testlarida faqat ruxsat etilgan fixture yoki loopback ishlating. Packageni tashqi reyestrga chiqarish alohida ruxsat talab qiladi.
