# 🔒 FIM — مراقب سلامة الملفات (File Integrity Monitor)

نظام مراقبة سلامة الملفات: يأخذ «بصمة» SHA-256 لكل ملفات مجلد تختاره (خط أساس)، ثم يكشف أي ملف **اتعدّل** أو **اتحذف** أو **اتضاف**، مع تنبيهات فورية، وسجل أحداث كامل، وتقرير HTML شيك، ولوحة متابعة ويب محلية.

فكرته هي نفس فكرة أدوات احترافية مثل Tripwire وAIDE المستخدمة في مراكز العمليات الأمنية (SOC) لاكتشاف العبث بالملفات — لكن ببايثون فقط وبدون أي مكتبات خارجية.

![لقطة من التقرير](screenshot.png)

📄 [تقرير مثال حي ولّدته الأداة](examples/demo-report.html)

## لماذا مراقبة سلامة الملفات؟

أي اختراق حقيقي تقريبًا يلمس ملفات: المهاجم يعدّل صفحات الموقع، يزرع backdoor، يغيّر إعدادات، أو يحذف أدلة. مراقب السلامة هو جرس الإنذار الذي يقول لك «ملف اتلمس» لحظة حدوثه.

## المميزات

- **خط أساس SHA-256** لكل ملف داخل المجلد (بما فيه المجلدات الفرعية)، مع الحجم وتاريخ التعديل **والصلاحيات**.
- **كشف دقيق** لأربعة أنواع من التغيير: جديد 🟢 / معدّل 🟠 / محذوف 🔴 / تغيير صلاحيات 🟣 — بمقارنة البصمات وليس التواريخ، فلا يخدعه تغيير التوقيتات.
- **تقييم خطورة لكل تغيير (v1.2.0):** كل ملف يُصنّف (أسرار/تنفيذي/سكربت/إعدادات/بدء تشغيل/ويب) وكل تغيير يأخذ درجة خطورة: حرج (مفتاح SSH مصرّح به جديد، setuid جديد)، عالٍ (سكربت عُدّل، ملف أسرار تغيّر، ملف أصبح قابلًا للتنفيذ، ملفات cron/بدء التشغيل)… مع شرح عربي/إنجليزي لسبب الخطورة.
- **فرق نصي حقيقي (diff):** للملفات النصية الحساسة (سكربتات وإعدادات وأسرار صغيرة) يحفظ خط الأساس المحتوى، وعند التعديل يعرض التقرير والطرفية الفرق سطرًا بسطر بصيغة unified diff.
- **كشف العبث بخط الأساس نفسه:** بصمة SHA-256 لملف الخط الأساس تُحفظ وتُتحقق عند كل فحص؛ أي تعديل خارجي يطلق تحذيرًا أحمر.
- **كشف التغيير الجماعي (Burst):** 25+ تغيير في فحص واحد يطلق إنذار نمط «برامج الفدية».
- **وضع المراقبة الحية `watch`** بفحص دوري وتنبيه فوري (مع صوت تنبيه اختياري).
- **سجل أحداث دائم** (`history.jsonl`) يحتفظ بكل فحص وكل تغيير بتاريخه.
- **تقرير HTML** عربي (RTL) افتراضيًا مع زر English: حالة المجلد، إحصائيات، وسجل زمني تفصيلي.
- **لوحة ويب محلية `ui`** بتحديث تلقائي: زر «افحص الآن» وزر «قبول الحالة كخط أساس جديد».
- **ملف `.fimignore`** لاستثناء ملفات أو أنماط (مثل `*.log` أو `cache/*`).
- **كود خروج ذكي:** `check` يرجع 1 عند وجود تغييرات — جاهز للاستخدام داخل سكربتات وCI.
- يعمل على كالي لينكس وويندوز وماك، بايثون 3.8+ فقط.

## التشغيل خطوة بخطوة

### 1) أنشئ خط الأساس (مرة واحدة)

```bash
python3 fim.py init /path/to/folder
```

### 2) افحص عند الحاجة

```bash
python3 fim.py check /path/to/folder --report report.html
```

### 3) أو راقب باستمرار

```bash
python3 fim.py watch /path/to/folder --interval 5 --report report.html --beep
```

### 4) لوحة الويب

```bash
python3 fim.py ui /path/to/folder --port 8001
```

### 5) بعد تغييرات مقصودة، حدّث خط الأساس

```bash
python3 fim.py rebaseline /path/to/folder
```

## كل الأوامر والخيارات

| الأمر | الوظيفة |
|---|---|
| `init <folder>` | إنشاء خط أساس جديد للمجلد |
| `check <folder>` | فحص واحد مقارنة بخط الأساس (يرجع 1 عند وجود تغيير) |
| `check --report FILE` | مع كتابة تقرير HTML |
| `watch <folder>` | مراقبة مستمرة بتنبيهات فورية |
| `watch --interval N` | عدد الثواني بين الفحوصات (افتراضي 10) |
| `watch --report FILE` | تحديث تقرير HTML بعد كل فحص |
| `watch --beep` | صوت تنبيه عند رصد تغيير |
| `rebaseline <folder>` | اعتبار الوضع الحالي هو الأصل السليم الجديد |
| `report <folder> [-o FILE]` | توليد تقرير HTML من سجل الأحداث |
| `history <folder> [--limit N]` | عرض سجل الأحداث في الترمينال |
| `ui <folder> [--host H] [--port P]` | لوحة الويب المحلية (افتراضي `127.0.0.1:8001`) |
| `--version` | إظهار الإصدار |

## استثناء ملفات

ضع ملف `.fimignore` داخل المجلد المراقب، نمط في كل سطر:

```
*.log
*.tmp
cache/*
node_modules/*
```

## أين تُحفظ البيانات؟

داخل المجلد المراقب نفسه في مجلد خفي `.fim/`:
- `baseline.json` — بصمات خط الأساس
- `history.jsonl` — سجل كل الأحداث

## جرّبه في دقيقة

```bash
mkdir demo && echo "secret" > demo/important.txt
python3 fim.py init demo
echo "hacked" >> demo/important.txt
python3 fim.py check demo        # 🚨 يكشف التعديل فورًا
```

## سيناريوهات استخدام حقيقية

- مراقبة ملفات موقعك المستضاف لاكتشاف أي defacement.
- مراقبة مجلد إعدادات حساس (`/etc` على لينكس مثلًا).
- التحقق من سلامة ملفات دليل جنائي رقمي بعد نسخها.

---

## 🖱️ التحميل والتشغيل بدبل كليك (أسهل طريقة)

1. نزّل النسخة المناسبة من صفحة [Releases](https://github.com/minasar326-rgb/file-integrity-monitor/releases):
   - **كالي / لينكس**: الملف `fim-linux`
   - **ويندوز**: الملف `fim-windows.exe`
2. شغّله:
   - ويندوز: دبل كليك على `fim-windows.exe`
   - لينكس/كالي: `chmod +x fim-linux` مرة واحدة، وبعدين `./fim-linux`
3. هيتفتحلك المتصفح: اختار المجلد اللي عايز تحميه من الصفحة نفسها (بتفتح المجلدات بالضغط)، ودوس **راقب المجلد ده**.
4. دوس **سجّل الحالة السليمة** عشان تتاخد بصمة لكل ملف، وبعدها **افحص الآن** يكشف أي ملف اتعدّل أو اتضاف أو اتمسح. الأداة بتقرأ الملفات بس ومش بتعدّل فيها.

## 🖱️ Download and double-click (easiest)

1. Download from [Releases](https://github.com/minasar326-rgb/file-integrity-monitor/releases): `fim-linux` (Kali/Linux) or `fim-windows.exe` (Windows).
2. Windows: double-click. Linux: `chmod +x fim-linux` once, then `./fim-linux`.
3. Your browser opens; pick the folder to protect inside the page (click through folders) and press **Watch this folder**.
4. Press **Record clean state** to fingerprint every file, then **Check now** to catch any modified, added or deleted file. The tool only reads files.
Running with no arguments starts this app mode; the CLI (`init`, `check`, `watch`, `ui`, ...) is unchanged.

---
---

# 🔒 FIM — File Integrity Monitor (English)

A zero-dependency file integrity monitoring system: take a SHA-256 baseline of any folder (content + permissions), then detect **modified**, **deleted**, **added** and **permission-changed** files with instant alerts, per-change risk scoring (secrets/scripts/startup/setuid), real unified diffs of changed text files, baseline tamper-evidence, ransomware-style mass-change burst alerts, a permanent history log, a polished bilingual HTML report, and a live local web dashboard.

The same idea as professional SOC tools like Tripwire and AIDE, in a single Python file.

## Quick start

```bash
python3 fim.py init /path/to/folder                              # 1. baseline
python3 fim.py check /path/to/folder --report report.html        # 2. one-shot check
python3 fim.py watch /path/to/folder --interval 5 --beep         # 3. live watch
python3 fim.py ui /path/to/folder                                # 4. web dashboard
python3 fim.py rebaseline /path/to/folder                        # 5. accept new state
```

| Command | Purpose |
|---|---|
| `init <folder>` | create the baseline |
| `check <folder> [--report FILE]` | one comparison (exit code 1 on changes) |
| `watch <folder> [--interval N] [--report FILE] [--beep]` | continuous monitoring with alerts |
| `rebaseline <folder>` | accept the current state as the new baseline |
| `report <folder> [-o FILE]` | render the HTML report from history |
| `history <folder> [--limit N]` | print the event log |
| `ui <folder> [--host H] [--port P]` | local web dashboard (default `127.0.0.1:8001`) |

## Exclusions

Create `.fimignore` inside the watched folder, one fnmatch pattern per line (`*.log`, `cache/*`, ...).

## Data

State lives inside the watched folder under `.fim/`: `baseline.json` (hashes) and `history.jsonl` (events).

## License

MIT — see [LICENSE](LICENSE).
