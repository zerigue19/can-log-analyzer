# can-log-analyzer — تحليل سجلات CAN

**المطور / Developer: Zeraig Amine** · الإصدار 1.0.0 · ترخيص MIT

أداة سطر أوامر بلغة Python 3 (المكتبة القياسية فقط، بلا أي اعتماديات وبلا شبكة)
لتحليل سجلات CAN: إحصاء لكل معرّف، فترات الإطارات، عدّ الأسطر المشوهة وإطارات
الخطأ، تصفية حسب المعرّف أو نمط البيانات، وتصدير JSON/CSV وتقرير نصي عربي.
تُقرأ الملفات بالبث سطراً بسطر، فلا تُحمَّل كاملة في الذاكرة.

A dependency-free Python 3 CLI that analyses CAN logs (candump / simple CSV):
per-ID statistics, frame periods, malformed-line and error-frame counts,
ID/hex-pattern filtering, and JSON/CSV/Arabic-text export. Files are streamed
line by line.

## المتطلبات / Requirements

- Python 3.8 أو أحدث (اختُبر على 3.12.3). لا حزم خارجية.

## صيغ الإدخال / Input formats

### 1) candump

```text
(1700000000.000000) can0 123#DEADBEEF00112233
can0 123 [8] DE AD BE EF 00 11 22 33
(1700000000.250000) can0 18DAF110#0102030405060708
can0 123#R
can0 123##1AABBCCDDEEFF00112233445566778899
(1700000000.400000) can0 20000080 [8] 00 00 00 00 00 00 00 00
```

- الصيغة المضغوطة `id#data` وصيغة الأقواس `id [len] byte byte ...`، بطابع
  زمني بين قوسين أو بدونه، ومع علامة اتجاه اختيارية `RX`/`TX`.
- معرّفات موسعة 29 بت، طلبات بعيدة RTR (`123#R` أو `[0] remote request`)،
  وإطارات CAN FD (`id##<flags><data>` حتى 64 بايت؛ الكلاسيكي حتى 8 بايت).
- إطارات الخطأ على نمط لينكس (معرّف فيه بت `CAN_ERR_FLAG = 0x20000000` مثل
  `20000080`)، وأسطر فيها `ERROR`/`ERRORFRAME`.
- الأسطر الفارغة والتعليقات التي تبدأ بـ `#` أو `//` تُتخطى ولا تُعد مشوهة.

### 2) CSV بسيطة / Simple CSV

```csv
timestamp,channel,id,data
1700000000.000000,can0,123,DEADBEEF00112233
1700000000.150000,can0,456,11 22 33 44
```

- الأعمدة: `timestamp,channel,id,data` أو `timestamp,id,data` (بلا قناة).
- ترويسة اختيارية؛ الأسماء المعروفة: `timestamp/time/ts`،
  `channel/interface/bus`، `id/can_id/identifier`، `data/payload/bytes`،
  وبأي ترتيب.
- `timestamp` بالثواني (عدد عشري)، `id` سداسي عشري (بادئة `0x` اختيارية)،
  `data` سداسي عشري متصل أو مفصول بمسافات، والفارغ يعني صفر بايت.
- الصيغة تُكتشف تلقائياً (`--format auto`) ويمكن فرضها بـ
  `--format candump` أو `--format csv`.

## الاستعمال / Usage

```bash
# تحليل ملف العينة (تقرير عربي على الشاشة)
python3 can_log_analyzer.py examples/sample.log

# تصفية حسب معرّف ونمط بيانات مع إظهار الإطارات المطابقة
python3 can_log_analyzer.py examples/sample.csv --id 123 --data-pattern DEAD --show-matches

# عدة معرّفات + تصدير
python3 can_log_analyzer.py examples/sample.log --id 123,456 \
    --json result.json --csv stats.csv --report report.txt \
    --matches-file matches.log

# من الإدخال القياسي
cat examples/sample.log | python3 can_log_analyzer.py -
```

على Windows: `run.bat examples\sample.log --show-matches`
(يستعمل `py -3` إن وُجد وإلا `python`، ويمرر كل الوسائط).

### خيارات رئيسية / Main options

| الخيار | الوصف |
|---|---|
| `--format auto\|candump\|csv` | صيغة الإدخال (افتراضي `auto`) |
| `--id HEX` | تصفية بمعرّف hex؛ قابل للتكرار أو مفصول بفواصل |
| `--data-pattern HEX` | نمط hex جزئي داخل البيانات (مسافات مسموحة) |
| `--show-matches` | طباعة الإطارات المطابقة بعد التقرير |
| `--matches-file PATH` | كتابة المطابقة بصيغة candump إلى ملف |
| `--json/--csv/--report PATH` | تصدير JSON / إحصاء CSV / تقرير عربي |
| `--quiet` | كتم التقرير على الشاشة |
| `--max-lines N` | حد الأسطر (افتراضي 2,000,000) |
| `--max-file-size-mb N` | حد حجم الملف MiB (افتراضي 512) |
| `--max-malformed-examples N` | أمثلة الأسطر المشوهة المحفوظة (افتراضي 10) |
| `--max-matches N` | أقصى إطارات مطابقة معروضة (افتراضي 10,000) |

الإحصاءات تصف الإطارات المطابقة للتصفية؛ عدّ الأسطر والأسطر المشوهة يصف
الملف كله دائماً. ملف إخراج يطابق ملف الإدخال يُرفض حتى لا يُكتب فوقه.

## مثال مخرجات حقيقي / Real example output

`python3 can_log_analyzer.py examples/sample.log` (مختصر):

```text
تقرير تحليل سجل CAN — can-log-analyzer 1.0.0
المطور: Zeraig Amine
المصدر: examples/sample.log
============================================================
إجمالي الأسطر: 11
إطارات محللة (قبل التصفية): 9
أسطر مشوهة/غير قابلة للتحليل: 1
إطارات خطأ: 1
إطارات طلب بعيد RTR: 1
المدة: 0.500000 s
معدل الإطارات: 18.00 إطار/ثانية

إحصاء لكل معرّف:
  can0 0x123: العدد=5 أول=1700000000.000000 آخر=1700000000.500000 الفترة(متوسط/أدنى/أقصى)=125.000 ms/100.000 ms/150.000 ms أطوال البيانات=[0×1, 8×4] (RTR×1)
  can0 0x456: العدد=2 ... الفترة(متوسط/أدنى/أقصى)=150.000 ms/150.000 ms/150.000 ms أطوال البيانات=[4×2]
  can0 0x18DAF110: العدد=1 ... (موسع)
  can0 0x20000080: العدد=1 ... (خطأ)

أمثلة على الأسطر المشوهة (حتى 1):
  سطر 10: this line is malformed
```

## ما يُحسب / What is computed

- لكل (قناة، معرّف): العدد، أول/آخر طابع زمني، الفترة المتوسطة والدنيا
  والقصوى بين الإطارات المتتالية، توزيع أطوال البيانات، عدّا RTR وFD.
- الإجماليات: الأسطر، الإطارات، المدة، معدل الإطارات، إطارات الخطأ/RTR/FD/
  الموسعة، والأسطر المشوهة مع أمثلة محدودة وأسبابها.
- الطوابع الزمنية خارج الترتيب تُعدّ وتُعرض ولا تدخل في متوسط الفترة.

## حدود وقصور صريح / Limits and honest limitations

- لا فكّ ترميز إشارات DBC ولا تفسير لبيانات خاصة بمصنّع؛ التحليل على مستوى
  الإطار فقط.
- راية CAN FD الأصلية لا تُحفظ عند كتابة الإطارات المطابقة (تُكتب `##0`)،
  وبيانات RTR تُمثَّل بأصفار بطول DLC في الإحصاء.
- سطر أطول من 8192 حرفاً يُعد مشوهاً؛ الترميز UTF-8 مع استبدال المحارف
  غير الصالحة (فتصبح أسطرها مشوهة غالباً).
- تجاوز حد الحجم/الأسطر يوقف التحليل برسالة خطأ واضحة ورمز خروج 2.

## الاختبارات / Tests

```bash
python3 -m unittest discover -s tests -v
```

32 اختباراً بسجلات تركيبية (candump، CSV، أسطر مشوهة، فترات، تصفية،
تصدير، حدود) — كلها ناجحة عند التسليم.

## البنية / Layout

```text
can_log_analyzer.py        الأداة كاملة (محلّل + إحصاء + CLI)
run.bat                    مشغّل Windows
examples/sample.log        عينة candump
examples/sample.csv        عينة CSV
tests/test_can_log_analyzer.py
README.md · LICENSE (MIT) · .gitignore
```

## الترخيص / License

MIT — Copyright (c) 2026 Zeraig Amine. انظر `LICENSE`.
