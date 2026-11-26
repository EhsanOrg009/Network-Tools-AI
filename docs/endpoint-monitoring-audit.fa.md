# ممیزی پیش از پیاده‌سازی Advanced Endpoint Monitoring

تاریخ ممیزی: ۲۰۲۶-۱۱-۲۵. مبنای کار، working tree محلی است؛ هیچ fetch، pull، reset یا تغییر تاریخچه انجام نشده است.

## Git و حفاظت از تغییرات قبلی

- شاخه: `main`، HEAD: `b647d05c37dbad6557e09fb385bd5cd4944bfff1`.
- `git cat-file -e` و `git show --stat` وجود commit بنیاد را تأیید کردند؛ commit شامل ۳۴ فایل است.
- `main` یک commit جلوتر از `origin/main` گزارش شده است؛ این وضعیت محلی است و تازه بودن remote تأیید نشده است.
- remoteهای `origin` و `ehsan` به `https://github.com/EhsanOrg009/Network-Tools-AI.git` اشاره می‌کنند.
- index اولیه خالی است؛ ۱۲ فایل tracked تغییرکرده و یک فایل untracked وجود دارد.
- diff کامل، diff staged، وضعیت، تاریخچه و محتوای اولیهٔ تمام این فایل‌ها با SHA-256 در `/tmp/networktools-endpoint-audit-h1x38rmu/` ذخیره شد.
- پس از بازیابی جلسه، تمام ۱۳ checksum دوباره تأیید شد؛ پیش از تهیهٔ این ماتریس کد تغییر نکرده است.

فایل‌های دارای تغییر قبلی:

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
tests/test_dashboard_api.py
tests/test_openapi_docs.py
src/netagent/services/telemetry.py (untracked)
```

تغییرات Overview، export report، security score و console از این فاز مستقل‌اند. در `endpoint_agent.py` تغییرات console با پیش‌نویس پایش هم‌زمان هستند. هیچ‌یک نباید از بین برود یا با staging کلی وارد commit این فاز شود.

## ماتریس قابلیت‌های واقعی در ابتدای کار

«پیش‌نویس» در این جدول به معنی کد موجود در تغییرات قبلی، بدون آزمون اختصاصی و بدون تأیید کامل مسیر end-to-end است؛ وجود تعریف Metric Item به تنهایی پشتیبانی عملیاتی نیست.

| قابلیت | Linux در کد اولیه | Windows در کد اولیه | محل موجود | وضعیت اولیه | کار لازم |
|---|---|---|---|---|---|
| CPU کل و idle | `/proc/stat`، تفاضل total/idle | `GetSystemTimes` | `parse_proc_stat`, `CpuDeltaTracker` | پیش‌نویس | صحت idle در برابر iowait، reset و ترتیب monotonic، آزمون native |
| CPU هر هسته | خط‌های `cpuN` | جمع‌آورنده ندارد، تعریف آن Windows را نیز تبلیغ می‌کند | `EndpointTelemetryCollector` | جزئی | جمع‌آوری قابل اعتماد Windows یا اعلام محدودیت، سقف منابع |
| Load 1/5/15 و تعداد هسته | `/proc/loadavg` | تعداد هسته و queue، بدون load | `parse_proc_loadavg`, `_read_windows_cpu_counters` | پیش‌نویس | حفظ معنای جداگانهٔ queue، دسترس‌پذیری صادقانه |
| RAM | `/proc/meminfo`؛ fallback تخمینی available | `GlobalMemoryStatusEx` و CIM fallback | `_read_memory_and_swap_snapshot` | بنیاد RAM دارد؛ توسعه پیش‌نویس | available دقیق، واحد/ورودی نامعتبر، خطای permission |
| Swap/Pagefile | SwapTotal/SwapFree | `Win32_PageFileUsage` | همان snapshot | پیش‌نویس | نبود swap در برابر خطای جمع‌آوری، عدم تبدیل NULL به صفر |
| ظرفیت filesystem | mountinfo/mounts + statvfs | GetLogicalDriveStrings/GetDiskFreeSpaceEx | `collect_filesystems` | پیش‌نویس | شناسهٔ منبع، حذف pseudo/remote، mount ناپدیدشده، native ABI |
| Disk I/O | diskstats، فقط whole disks، حذف dm/md/partition | کلاس خام PhysicalDisk در CIM | `collect_disk_io` | پیش‌نویس | واحد ۵۱۲ بایتی sector، counter/reset، پشتیبانی وابسته به provider |
| RX/TX bytes و packets | `/proc/net/dev` | NetAdapterStatistics | snapshot مشترک inventory/traffic/telemetry | bytes در بنیاد؛ توسعه پیش‌نویس | حذف صفرهای ساختگی Windows، چند رابط و دادهٔ ناقص |
| errors/drops جهت‌دار | ستون‌های net/dev | properties کارت شبکه | همان snapshot | پیش‌نویس | دسترس‌پذیری هر property، sysfs fallback، آزمون‌ها |
| speed و oper/admin | sysfs speed/operstate/flags | NetAdapter | `_read_linux_sysfs_net` | پیش‌نویس | سرعت unknown، حالت ناشناخته، هویت پایدار رابط |
| rate و bandwidth | tracker با monotonic | همان tracker | `InterfaceRateTracker`؛ fallback در telemetry service | دو مسیر پیش‌نویس | یک قرارداد مشترک، restart/replacement/reset، تاریخچهٔ gap |
| سرویس allowlist | systemctl show | sc query/qc | `collect_monitored_services` | پیش‌نویس | تطبیق بر اساس Id، حذف از allowlist، native SCM، timeout/output |
| sensor اختیاری | thermal/hwmon | ندارد | `read_linux_thermal_sensors` | پیش‌نویس | جلوگیری از ادغام حسگرهای هم‌نام، permission/unavailable |
| uptime | inventory | inventory CIM | `collect_boot_uptime` | قبلاً موجود | متریک و timestamp قابل اتکا در نمای عملکرد |
| Metric Engine، sample/latest، WAL | مشترک | Agent مستقل از سرور | `metric_store.py`, `database.py` | پیاده‌سازی‌شده و آزموده | افزایش validation عامل و cardinality؛ حفظ atomic/latest |
| Scheduler و JobManager | سرور، probe/synthetic | تنظیم Agent در heartbeat | `scheduler.py` و حلقهٔ Agent | بنیاد موجود؛ category planner پیش‌نویس | استفاده از سیاست همین Scheduler، جمع‌آوری خارج poll، coalescing |
| Telemetry و durable outbox | مشترک | مشترک | ResultSpool + API `/metrics` | پیاده‌سازی‌شده و آزموده | تقسیم batch بر اساس بایت، حفظ ack/retry/restart |
| Query تاریخی و تجمیع | MetricStore موجود | مشترک | untracked `services/telemetry.py` | API خام موجود؛ aggregate وصل نشده | API مدیر bounded، freshness هر measurement، gap در نرخ |
| Dashboard عملکرد Agent | ندارد | ندارد | AgentDetail فقط inventory/traffic | پیاده‌سازی‌نشده | تب عملکرد فارسی RTL، نمودارها، حالت missing/stale/error |

## مسیر دادهٔ موجود و نقاط اتصال

جمع‌آورنده‌های endpoint در اسکریپت standalone و فقط با stdlib هستند. RAM و interface bytes بنیاد از `collect_system_metrics()` به `ResultSpool.metric_outbox` می‌روند. worker تحویل موجود، همان اعتبارنامهٔ Agent و endpoint `/api/agent/v1/metrics` را استفاده می‌کند. سرور هویت را از credential می‌گیرد و receipt، sample و latest را اتمیک در `SqliteMetricStore` ثبت می‌کند. timestamp قدیمی latest جدید را بازنویسی نمی‌کند. API مدیر `metrics/items`, `metrics/series`, `metrics/samples` موجود است.

پیش‌نویس، collectorهای بیشتری را نرمال و categoryها را در heartbeat تبلیغ می‌کند؛ اما collector در poll اصلی اجرا می‌شود. MetricStore فعلی اجازهٔ fallback برای key ناشناخته می‌دهد و محدودیت تعداد resource ندارد. سرویس تجمیع untracked از MetricStore می‌خواند ولی هیچ route یا Dashboard component از آن استفاده نمی‌کند. دادهٔ hardware در AgentDetail فقط از inventory نمایش داده می‌شود.

مرزبندی توسعه: همین جمع‌آورنده‌ها تکمیل می‌شوند؛ MetricStore، SQLite، احراز هویت، JobManager، Scheduler و ResultSpool جایگزین یا تکثیر نمی‌شوند. جمع‌آوری فرآیند/command line یا کنترل سرویس افزوده نمی‌شود.

## آزمون مبنا، پیش از تغییر کد

| اجرا | نتیجه واقعی |
|---|---|
| `.venv/bin/python -m pytest -q` | **666 passed, 4 skipped**؛ 103.29s |
| `npm test -- --reporter=dot` در dashboard | **70 passed** در **14 files**؛ 7.63s |
| `npm run build` در dashboard | موفق؛ TypeScript و Vite |

چهار skip از آزمون‌های موجود live-Ollama و opt-in هستند. آزمون‌های جدید باید fixture/mock باشند و از سخت‌افزار واقعی، شبکهٔ عملیاتی، privilege یا مدل production استفاده نکنند.
