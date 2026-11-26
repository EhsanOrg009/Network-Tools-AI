# تحویل پایش پیشرفتهٔ Endpoint

## تکمیل داشبورد در ۲۶ نوامبر ۲۰۲۶

از «عامل‌ها» دستگاه را باز کنید و تب **عملکرد** را انتخاب کنید. برای هر منبع، مقدار، دسترس‌پذیری و زمان مشاهده از API همان عامل می‌آید. انتخاب رابط یا دیسک و تغییر بازه از یک ساعت تا هفت روز، نمودار مربوط را عوض می‌کند. [راهنمای عملکرد و کاتالوگ](endpoint-monitoring.fa.md)

| بررسی | مبنای این ادامه | درخت کاری نهایی | محتوای انتخاب‌شده برای کامیت |
|---|---|---|---|
| Backend | ۷۷۸ موفق، ۴ skip | ۷۸۲ موفق، ۴ skip | ۷۸۰ موفق، ۴ skip |
| Dashboard | ۷۲ موفق در ۱۵ فایل | ۹۷ موفق در ۱۷ فایل | ۹۷ موفق در ۱۷ فایل |
| TypeScript و Vite | موفق | موفق | موفق |

دو آزمون محلی Overview و خروجی گزارش همراه با تغییرات قبلی کاربر بیرون از کامیت حفظ شدند. چهار skip مربوط به آزمون‌های اختیاری Ollama هستند. مرورگر واقعی Chrome، ۴۶ سناریو شامل ۸ سناریوی عملکرد را با FastAPI و داده‌های ساختگی اجرا کرد. نمودار، انتخاب منبع، زمان، تم، RTL، نمایش موبایل و حفظ تاریخچهٔ عامل آفلاین بررسی شدند. [رکورد مرورگر عملکرد](dashboard/performance-verification.json)

برای تازه‌سازی مقادیر جاری، پارامتر اختیاری `include_history=false` خواندن نمودارها را حذف می‌کند. `configured_services` سرویس‌های مجاز را پیش از اولین مشاهده نیز معرفی می‌کند. فیلتر سری بومی، شمارنده‌های هم‌نام یک probe مدیریتی را از نرخ رابط یا دیسک عامل جدا نگه می‌دارد. در Linux، علاوه بر fixtureها، دو برداشت محلی بومی برای CPU، RAM، Swap، فایل‌سیستم، Disk I/O، رابط‌ها و حسگر انجام شد. پوشش Windows بر پایهٔ fixture و mock است.

مبنای ادامه، شاخهٔ `main` روی `b647d05` با ۲۰ فایل تغییرکرده، ۱۴ فایل بدون ردیابی و index خالی بود. تغییرات Agent و Backend مرتبط با پایش همراه با تب عملکرد انتخاب شدند. تغییرات قبلی Overview، Console، export-report و پیش‌نویس محاسبات heartbeat در درخت کاری محفوظ‌اند.

گزارش زیر وضعیت تاریخی ۲۵ نوامبر ۲۰۲۶ را پیش از پیاده‌سازی داشبورد ثبت می‌کند.

## گزارش تاریخی مرحلهٔ Agent و Backend

**نتیجه: تحویل کامل نشده است.** Agent و backend از Collector بومی تا outbox، API احرازهویت‌شده، MetricStore و API تاریخچه/عملکرد به‌صورت یکپارچه توسعه و تست شده‌اند. نمای عملکرد Agent Detail ساخته نشده است؛ ساخت آن توسط فیلتر محتوا مسدود شد و تکرار نشده است. شرط درخواست برای commit نهایی پس از تکمیل پیاده‌سازی برقرار نیست؛ commit جدید یا push انجام نشده است.

## ۱. وضعیت اولیهٔ مخزن

مبنای کار working tree محلی بود. شاخه main روی `b647d05c37dbad6557e09fb385bd5cd4944bfff1` قرار داشت و branch -vv آن را یک commit جلوتر از origin/main نشان می‌داد. index خالی بود؛ ۱۲ فایل tracked تغییرکرده و یک فایل untracked پیدا شد. وضعیت remote فقط همان اطلاعات Git محلی بود و fetch/pull برای تازه‌سازی انجام نشد.

## ۲. تأیید commit قبلی

`git cat-file -e ...^{commit}` موفق بود؛ `git show --stat` commit بنیاد با پیام `feat(monitoring): establish metric foundation and event observability` و ۳۴ فایل را نشان داد. log، branch و remote بررسی شدند. مبنا از GitHub جایگزین نشد؛ remoteهای origin و ehsan به مخزن مشخص‌شده اشاره داشتند.

## ۳. تغییرات قبلی و حفاظت از آن‌ها

فهرست واقعی از گزارش تاریخی نه‌فایلی بزرگ‌تر بود. فایل‌های اولیه:

```text
dashboard/src/components/icons.tsx
dashboard/src/lib/types.ts
dashboard/src/pages/Overview.tsx
dashboard/src/styles/theme.css
endpoint_agent.py
src/netagent/api/agent_routes.py
src/netagent/api/dashboard_routes.py
src/netagent/config.py
src/netagent/migrations.py
src/netagent/services/console.py
src/netagent/services/telemetry.py
tests/test_dashboard_api.py
tests/test_openapi_docs.py
```

diff کامل، index، log، status، محتوا و SHA-256 همهٔ فایل‌های اولیه در `/tmp/networktools-endpoint-audit-h1x38rmu/` ثبت شد. پس از بازیابی جلسه نیز checksumها بررسی شدند. Overview، theme، icons، types، console backend و test_dashboard_api بدون تغییر task باقی مانده‌اند. AST مربوط به ConsoleSession و ConsoleManager در endpoint_agent با نسخهٔ اولیه یکسان است. تغییرات task در فایل‌های همپوشان جداگانه با initial/current diff در `task-review/` ذخیره شدند. هیچ reset/clean/restore، حذف تغییر کاربر، بازنویسی commit، staging کلی یا push انجام نشد.

## ۴. Collectorهای پیدا‌شده در ممیزی

بنیاد، RAM، Linux load و byteهای رابط را داشت. working tree اولیه علاوه بر آن، پیش‌نویس CPU/per-core، Swap، statvfs/volumes، diskstats/PhysicalDisk، counters/errors/drops/speed/state شبکه، service allowlist و thermal/hwmon را داشت. سرویس تجمیع telemetry untracked بود و به route یا Agent Detail وصل نشده بود. این‌ها پیش از کدنویسی در [ماتریس ممیزی](endpoint-monitoring-audit.fa.md) ثبت شدند و Collector موازی از نو ساخته نشد.

## ۵. اجزای استفاده‌شدهٔ مجدد

Metric Item/Series/Sample، SqliteMetricStore، SQLite/WAL، JobManager، MonitoringScheduler، احراز هویت/enrollment/revocation، ResultSpool، worker تحویل، inventory، APIهای admin metrics و retention قبلی حفظ شدند. Event/AI instrumentation تغییر سیاست نداد. دومین database، outbox، سیستم credential یا scheduler مستقل افزوده نشد.

## ۶. پیاده‌سازی‌ها و طبقه‌بندی نهایی

| قابلیت | طبقه‌بندی | وضعیت واقعی |
|---|---|---|
| Metric Engine و storage | قبلاً پیاده‌سازی‌شده و استفادهٔ مجدد | validation عامل، metadata/cache و history/rate به همان adapter افزوده شد |
| Scheduler و JobManager | قبلاً پیاده‌سازی‌شده و استفادهٔ مجدد | endpoint_policy از Itemهای همان Scheduler و due loop موجود |
| CPU Linux | کاملاً پیاده‌سازی‌شده در محدودهٔ پشتیبانی | total/per-core تا سقف، idle، iowait، load و core count؛ fixtureهای معتبر/خراب/reset |
| CPU Windows | پیاده‌سازی بومی و آزمون mock؛ محدود | aggregate/per-core تا ۶۴ CPU؛ گروه بزرگ‌تر unsupported؛ اجرای واقعی Windows انجام نشده |
| RAM/Swap | کاملاً پیاده‌سازی‌شده در محدودهٔ منابع موجود | RAM واقعی/available و swap/pagefile با نبود ظرفیت صادقانه |
| Filesystem capacity | کاملاً پیاده‌سازی‌شده؛ metadata محدود Windows | mount/volume جدا، exclusions، reserved space، quota، permission/absence؛ فرمت NTFS/ReFS query نشده |
| Disk I/O Linux | کاملاً پیاده‌سازی‌شده در policy انتخاب‌شده | whole block device، byte/ops/time/busy؛ بدون جمع partition/dm/md |
| Disk I/O Windows | جزئی و مشروط | raw byte/ops از provider داخلی؛ time/busy پشتیبانی نمی‌شود؛ هویت asset فیزیکی پایدار کامل نیست |
| Network counters/state/speed | کاملاً پیاده‌سازی‌شده در قابلیت OS/provider | جهت‌ها جدا، optional propertyها NULL، inventory قبلی حفظ شده |
| Rate و bandwidth | کاملاً پیاده‌سازی‌شده در MetricStore/API | monotonic/epoch/reset/gap، uint64 دقیق، درصد فقط با دو جهت و ظرفیت معتبر |
| Service allowlist | کاملاً پیاده‌سازی‌شده در محدودهٔ OS | systemd یا SCM فقط query؛ نبود systemd unsupported |
| Sensors | جزئی/اختیاری | native Linux thermal/hwmon؛ Windows unsupported؛ CPU/disk attribution تعویق افتاده |
| Offline telemetry | قبلاً پیاده‌سازی‌شده و استفادهٔ مجدد/تکمیل | byte-aware chunking و commit جمعی در همان spool؛ retry/ack/restart محفوظ |
| Performance API | کاملاً پیاده‌سازی‌شده | readonly، admin-auth، bounded history و منابع متعدد |
| Agent Performance dashboard | طراحی‌شده ولی پیاده‌سازی‌نشده | ساخت مسدود شد؛ AgentDetail تغییر نکرده است |
| Chart/type آمادگی | جزئی | TrendChart موجود gap/units/timestamp را پشتیبانی می‌کند؛ قرارداد TypeScript آماده است |
| Trigger/Problem/AI Gate/Correlation/Remediation | عمداً تعویق‌افتاده | هیچ کنترل یا تغییر خودکار شبکه/سرویس افزوده نشد |
| commit نهایی | انجام‌نشده | شرط تکمیل فاز برقرار نیست؛ index خالی ماند |

## ۷. عملکرد Linux

proc/stat/loadavg/meminfo/diskstats/netdev و sysfs منابع بومی‌اند؛ mountinfo/mounts و statvfs برای ظرفیت؛ systemctl show یک subprocess خواندنی برای allowlist. pseudo/tmpfs/cgroup/overlay و remoteهای شناخته‌شده پیش‌فرض حذف‌اند و include/exclude تنظیم‌پذیر است. هر منبع هویت و Series جدا دارد. هیچ hardware واقعی معیار صحت تست‌ها نبود.

## ۸. عملکرد Windows

GetSystemTimes، NtQuerySystemInformation، GetActiveProcessorCount، GlobalMemoryStatusEx، GetTickCount64، APIهای drive/volume و SCM با ABI صریح و pointerهای صحیح استفاده شدند. CIM/PageFileUsage، PerfRawData PhysicalDisk و NetAdapter/Statistics فقط با script ثابت/UTF-8/timeout/output bound استفاده می‌شوند. نام propertyهای packet/link/state با دو مرجع رسمی Microsoft تطبیق داده شد. این گزارش ادعای اجرای واقعی Windows، administrator test یا صحت سخت‌افزار واقعی ندارد.

## ۹. CPU

مقادیر از تفاوت counterهای متوالی‌اند؛ نمونهٔ اول صفر نیست. elapsed غیرمثبت، out-of-order، reset، کاهش component یا malformed input مقدار unavailable می‌دهد. guest دوباره جمع نمی‌شود؛ busy غیر idle/non-iowait و دو درصد idle/iowait مستقل‌اند. loadهای Linux با queue ویندوز ادغام نمی‌شوند. سقف فعلی گزارش per-core ۲۵۶ است؛ Windows group بزرگ‌تر از ۶۴ برای درصد unsupported است.

## ۱۰. RAM و Swap

used=total−available، با MemAvailable واقعی و estimate صریح فقط در kernel قدیمی دارای فیلدهای لازم. Windows commit limit به‌جای pagefile استفاده نمی‌شود. Swap صفر، byteهای معلوم صفر و percentage NULL/not_configured دارد. فیلد خراب/ناموجود یا error مقدار سالم صفر ندارد.

## ۱۱. Disk و filesystem

total از fragment/block، used از total−all-free و available از سهم حساب جمع‌آورنده است. reserved space و quota درست تفکیک می‌شوند. fsid/device/mount یا native volume GUID هویت را می‌دهند. نبود/permission/remount منابع دیگر را خراب نمی‌کند؛ history حذف نمی‌شود. Windows metadata.fstype دستهٔ drive است و فرمت filesystem نیست.

## ۱۲. Disk I/O

byteها و عملیات تجمعی‌اند؛ Linux sector=512 byte. whole device انتخاب و از double counting با partition/dm/md جلوگیری می‌شود. read/write/busy milliseconds فقط Linux‌اند. منبع، OS block device/Windows disk number منطقی است و serial فیزیکی نیست؛ generation Linux در صورت وجود، پیوستگی نرخ را قطع می‌کند. تعویض فیزیکی در همان Windows slot هنگام offline بودن قابل تشخیص کامل نیست.

## ۱۳. رابط‌های شبکه

RX/TX bytes/packets/errors/dropped، speed و oper/admin اضافه/تکمیل شدند. Windows packet=sum(unicast,multicast,broadcast) و property ناموجود NULL است. GUID/index/permanent address/device information هویت را از IP جدا می‌کند؛ MAC تصادفی به‌تنهایی هویت جدید نیست. inventory index/GUID/IP/MAC قبلی منبع اطلاعات آدرس است. max(RX,TX)/capacity فقط با دو نرخ و speed تازه و reliable محاسبه می‌شود؛ virtual/unknown/asymmetric/stale capacity و نرخ reset درصد نمی‌سازند.

## ۱۴. سرویس‌ها

allowlist محلی/سرور صریح با حداکثر مجموع ۳۲، identifier معتبر و حالت خواندنی. Windows نام را case-insensitive نرمال می‌کند و Linux پاسخ بر اساس Id/Names، نه ترتیب stanza، match می‌شود. RUNNING، STOPPED، START_PENDING، STOP_PENDING، UNKNOWN و UNAVAILABLE مستقل‌اند. desired startup به صورت enabled/manual/static/disabled/unknown باقی می‌ماند. هیچ enumerate process یا restart/control اجرا نشد.

## ۱۵. کلیدها و واحدها

۴۷ native metric در [کاتالوگ فارسی](endpoint-monitoring.fa.md) و [کاتالوگ انگلیسی](endpoint-monitoring.md) ثبت/تکمیل شده‌اند. spelling موجود بنیاد مانند system.cpu.utilization، system.cpu.load، system.memory.total/available و network.interface.rx_bytes حفظ شد تا alias/Series تکراری ایجاد نشود. gaugeها numeric، cumulativeها counter و وضعیت‌ها state هستند؛ واحدها percent/bytes/packets/count/load/seconds/ms/bps/mbps/celsius/state. تعریف‌های قدیمی که Collector فعال ندارند، به‌عنوان اجرای جدید ادعا نشده‌اند.

## ۱۶. Scheduler و تنظیمات

Itemهای فعال در heartbeat به metric_items/metric_intervals می‌آیند؛ مدیر cadence را با API قبلی metrics/items بدون release جدید تغییر می‌دهد. interval مؤثر ۵ تا ۸۶۴۰۰ است. CPU/network ۱۵، RAM/swap/services ۳۰، filesystem/sensor ۶۰؛ disk byteهای قدیمی معمولاً ۶۰ و سایر I/Oها ۱۵. یک worker جدید با wake coalescing به lifecycle موجود اضافه شد. policy در State موجود برای restart offline ذخیره می‌شود؛ missed jobs replay نامحدود ندارند.

## ۱۷. مسیر telemetry

fixture/native snapshot → normalization → Item/resource Series → batch → همان ResultSpool → همان authenticated API → MetricStore/WAL → history/performance query. timestamp/ID پیش از HTTP ثابت است؛ old batch latest جدید یا NULL جدید را بازنویسی نمی‌کند. ۵۰۰ sample و byte limit در chunk رعایت می‌شوند؛ کل snapshot در spool reserve/commit می‌شود یا رد می‌شود، tail گم نمی‌شود. capacity/backoff/ack مالکیت و revocation قبلی حفظ شد.

## ۱۸. Backend و API

validation ثبت key/type/unit/resource، range/state/finite، uint64 exact metadata، timestamp و cardinality در Agent ingest تکمیل شد. keyed batch اتمیک/receipt-bound و unkeyed partial errors باقی‌اند. منبع سرویس باید در allowlist معتبر باشد. API جدید `GET /api/dashboard/v1/agents/{agent_id}/performance` با auth مدیر و hours≤168، points≤1000 و selector منبع همان عامل است. latest/history/freshness/last success ارائه می‌شوند؛ uptime inventory معتبر وقتی native key هرگز نرسیده استفاده می‌شود.

## ۱۹. Dashboard

فقط shared TrendChart و قرارداد TypeScript آماده شدند. نمودار موجود NULL/nonfinite را gap و صفر واقعی را مقدار واقعی می‌داند. **tab یا component عملکرد Agent ساخته نشده است**؛ AgentDetail بدون تغییر باقی است. loading/error/offline/stale/tableها و browser verification نمای درخواست‌شده تکمیل نشده‌اند. آزمون‌های ۱۵ فایل موجود/مشترک پاس شدند؛ این به معنی کارکردن صفحهٔ ناتمام نیست.

## ۲۰. migration و دیتابیس

migration 013_endpoint_metric_observations، last_metadata_json، last_success_epoch، index agent/resource و seed/metadata catalog را افزایشی به همان Metric schema اضافه می‌کند. migration 012 قبلی حفظ شد. latest metadata و last success با timestamps شرطی و history سازگارند. fixtureهای migration برای بازسازی صریح schema قدیمی اصلاح شدند؛ assertionهای حفاظت ID/sample/evidence ضعیف نشدند. هیچ دیتابیس عملیاتی باز یا commit نشد.

## ۲۱. امنیت و حریم خصوصی

credential عامل authoritative است؛ payload agent_id/host/source هویت دیگری را نمی‌گیرد. key ناشناخته ثبت خودکار نمی‌شود؛ resource/cardinality/batch/byte/finite/state/time محدودند. duplicate receipt و revocation رفتار سابق دارند. executable/script فقط ثابت، shell=False، native handle query rights، بدون serial، process commandline، environment، user session یا کنترل سرویس/شبکه. Zabbix، Trigger/AI gate جدید و remediation اضافه نشده‌اند.

## ۲۲. هزینه و منابع

Snapshot مشترک، یک worker ثابت و wake flag محدود، duplicate OS read per metric و backlog stale را کم می‌کنند. subprocessهای بومی ۵ تا ۸ ثانیه timeout معمول و output bound دارند؛ syscall kernel قابل قطع اجباری نیست ولی poll جداست. بنچمارک ۲۰۰ iteration ساختگی با ۲ core، ۲ interface، ۲ fs، یک disk و یک service، ۷۲ sample در آخرین batch داد: median=1.34 ms، p95=1.566 ms و traced peak=122323 bytes. این اندازه‌گیری فقط normalization/planning/tracking است؛ latency واقعی OS/Windows، HTTP و SQLite اندازه‌گیری نشده است.

## ۲۳. آزمون‌های اجراشده و نتایج دقیق

| اجرا | نتیجهٔ واقعی |
|---|---|
| Python مبنا قبل از تغییر | 666 passed, 4 skipped؛ 103.29s |
| Dashboard مبنا | 70 passed، 14 files؛ 7.63s |
| build مبنا | موفق |
| Collectorها + Metric API بررسی متمرکز | 127 passed؛ 7.58s |
| integration نهایی اختصاصی | 26 passed؛ 2.83s |
| Python کامل نهایی | **778 passed, 4 skipped؛ 99.97s** |
| Dashboard کامل نهایی | **72 passed، 15 files؛ 9.35s** |
| TypeScript/Vite build نهایی | **موفق؛ Vite 2.35s** |
| git diff --check | موفق، بدون خروجی خطا |
| native Windows واقعی | اجرا نشده |
| browser verification نمای عملکرد | اجرا نشده؛ نما وجود ندارد |

۱۱۲ case backend و ۲ case shared chart به مبنا افزوده شدند. تست‌ها fixture/mock و temporary database دارند؛ شبکهٔ واقعی/root/admin/production LLM نیاز ندارند. چهار skip همان live-Ollama opt-in قبلی‌اند. شکست‌های حین توسعه پنهان نشدند: fixture SELECT * با ستون جدید، count worker، توضیح path در OpenAPI، bucket/timestamp در fixture و selector ambiguous نمودار اصلاح شدند؛ تستی برای مخفی‌کردن شکست skip نشده است. logهای کامل نهایی در پوشهٔ audit خارج مخزن هستند.

## ۲۴. محدودیت‌های شناخته‌شده

نمای عملکرد ناتمام؛ Windows physical runtime تأیید نشده؛ group بیش از۶۴ CPU؛ providerهای اختیاری/permission؛ هویت disk منطقی و محدودیت تشخیص asset replacement؛ metadata فرمت filesystem Windows؛ cgroup quotas؛ sensor attribution؛ سقف lifetime و history/downsampling؛ snapshot بزرگ باید با ظرفیت chunk/spool تنظیم‌شده سازگار باشد. native kernel call غیرهمکار قابل kill توسط Python نیست. این موارد به‌عنوان پشتیبانی کامل ادعا نمی‌شوند.

## ۲۵. موارد تعویق‌افتاده

Dashboard عملکرد و browser/UX آن ناتمام است. CPU/disk-specific temperature، cgroup-aware limits، identity کامل asset، Trigger/Problem Management، correlation/aggregation/AI gate جدید و هر نوع automatic remediation تعویق افتاده‌اند. بخش‌های خارج از scope بازطراحی نشدند.

## ۲۶. تمام فایل‌های task و working tree

فایل‌های دارای delta متعلق به این task (بعضی همپوشان با baseline):

```text
README.fa.md
README.md
dashboard/src/components/charts.tsx
dashboard/src/lib/monitoring.ts
dashboard/src/test/monitoring-charts.test.tsx
docs/endpoint-monitoring-audit.fa.md
docs/endpoint-monitoring-delivery.fa.md
docs/endpoint-monitoring.fa.md
docs/endpoint-monitoring.md
endpoint_agent.py
src/netagent/api/agent_routes.py
src/netagent/api/dashboard_routes.py
src/netagent/config.py
src/netagent/migrations.py
src/netagent/schemas.py
src/netagent/services/endpoint_catalog.py
src/netagent/services/metric_store.py
src/netagent/services/scheduler.py
src/netagent/services/telemetry.py
tests/test_endpoint_cpu_memory.py
tests/test_endpoint_monitoring.py
tests/test_endpoint_network.py
tests/test_endpoint_result_spool.py
tests/test_endpoint_sensors.py
tests/test_endpoint_services.py
tests/test_endpoint_storage.py
tests/test_metric_migrations.py
tests/test_openapi_docs.py
```

تمام فایل‌هایی که پس از کار تغییرکرده یا untracked هستند، شامل تغییرات قبلی دست‌نخورده:

```text
README.fa.md
README.md
dashboard/src/components/charts.tsx
dashboard/src/components/icons.tsx
dashboard/src/lib/monitoring.ts
dashboard/src/lib/types.ts
dashboard/src/pages/Overview.tsx
dashboard/src/styles/theme.css
dashboard/src/test/monitoring-charts.test.tsx
docs/endpoint-monitoring-audit.fa.md
docs/endpoint-monitoring-delivery.fa.md
docs/endpoint-monitoring.fa.md
docs/endpoint-monitoring.md
endpoint_agent.py
src/netagent/api/agent_routes.py
src/netagent/api/dashboard_routes.py
src/netagent/config.py
src/netagent/migrations.py
src/netagent/schemas.py
src/netagent/services/console.py
src/netagent/services/endpoint_catalog.py
src/netagent/services/metric_store.py
src/netagent/services/scheduler.py
src/netagent/services/telemetry.py
tests/test_dashboard_api.py
tests/test_endpoint_cpu_memory.py
tests/test_endpoint_monitoring.py
tests/test_endpoint_network.py
tests/test_endpoint_result_spool.py
tests/test_endpoint_sensors.py
tests/test_endpoint_services.py
tests/test_endpoint_storage.py
tests/test_metric_migrations.py
tests/test_openapi_docs.py
```

## ۲۷. commit

SHA جدید: **وجود ندارد**. تعداد فایل commit‌شده: **۰**. پیام درخواستی `feat(agent): add advanced endpoint monitoring` ثبت نشده است. طبق شرط درخواست، commit نهایی باید پس از تکمیل implementation ساخته شود؛ بخش Dashboard ناتمام است. علاوه بر آن، Endpoint Agent و telemetry/migration/API دارای pre-existing hunks هستند که staging کاملشان مجاز نیست. برای جلوگیری از commit ناخواسته، index خالی باقی ماند و task-only diff قابل بازبینی ذخیره شد. commit بنیاد همچنان HEAD است؛ هیچ push یا تغییر remote انجام نشده است.

## ۲۸. وضعیت نهایی Git

شاخه main و HEAD `b647d05c37dbad6557e09fb385bd5cd4944bfff1`؛ index خالی؛ working tree عمداً dirty است. تمام فایل‌های بخش ۲۶ خارج commit باقی‌اند. وضعیت دقیق زیر از Git خوانده شده؛ خود این گزارش نیز untracked است:

```text
 M README.fa.md
 M README.md
 M dashboard/src/components/charts.tsx
 M dashboard/src/components/icons.tsx
 M dashboard/src/lib/types.ts
 M dashboard/src/pages/Overview.tsx
 M dashboard/src/styles/theme.css
 M endpoint_agent.py
 M src/netagent/api/agent_routes.py
 M src/netagent/api/dashboard_routes.py
 M src/netagent/config.py
 M src/netagent/migrations.py
 M src/netagent/schemas.py
 M src/netagent/services/console.py
 M src/netagent/services/metric_store.py
 M src/netagent/services/scheduler.py
 M tests/test_dashboard_api.py
 M tests/test_endpoint_result_spool.py
 M tests/test_metric_migrations.py
 M tests/test_openapi_docs.py
?? dashboard/src/lib/monitoring.ts
?? dashboard/src/test/monitoring-charts.test.tsx
?? docs/endpoint-monitoring-audit.fa.md
?? docs/endpoint-monitoring.fa.md
?? docs/endpoint-monitoring.md
?? src/netagent/services/endpoint_catalog.py
?? src/netagent/services/telemetry.py
?? tests/test_endpoint_cpu_memory.py
?? tests/test_endpoint_monitoring.py
?? tests/test_endpoint_network.py
?? tests/test_endpoint_sensors.py
?? tests/test_endpoint_services.py
?? tests/test_endpoint_storage.py
?? docs/endpoint-monitoring-delivery.fa.md

```

نسخهٔ recovery اولیه و diffهای task در `/tmp/networktools-endpoint-audit-h1x38rmu/` هستند. نتیجهٔ حاضر، backend/Agent تست‌شده و API قابل استفاده همراه مستندات و محدودیت صریح است؛ معیار پذیرش کاملِ OS → Dashboard → commit برآورده نشده است.
