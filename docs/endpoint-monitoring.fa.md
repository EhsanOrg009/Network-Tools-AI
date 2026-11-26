# قرارداد عملیاتی پایش پیشرفتهٔ Endpoint

در داشبورد، «عامل‌ها» را باز کنید، عامل را انتخاب کنید و به تب **عملکرد** بروید. این نما آخرین اندازه‌گیری‌ها، سلامت جمع‌آورنده‌ها و تاریخچهٔ همان عامل را از MetricStore و API خواندنی مدیر دریافت می‌کند.

مبنای معتبر، commit محلی `b647d05c37dbad6557e09fb385bd5cd4944bfff1` و تغییرات قبلی ثبت‌شده در [ممیزی اولیه](endpoint-monitoring-audit.fa.md) است. هیچ pull، جایگزینی تاریخچه یا push انجام نشده است. هیچ Server/Agent/API/Database یا runtime مربوط به Zabbix افزوده نشده است.

## معماری و استفادهٔ مجدد

```mermaid
flowchart LR
    OS[مشاهدهٔ بومی سیستم‌عامل] --> Collector[Collector مخصوص Linux یا Windows]
    Collector --> Normalization[نرمال‌سازی مشترک و شناسهٔ منبع]
    Scheduler[سیاست Metric Item در MonitoringScheduler موجود] --> Normalization
    Normalization --> Outbox[ResultSpool موجود]
    Outbox --> AgentAPI[API احرازهویت‌شدهٔ عامل]
    AgentAPI --> MetricStore[MetricStore و SQLite/WAL موجود]
    MetricStore --> ReadAPI[API خواندنی عملکرد و تاریخچه]
    ReadAPI --> Dashboard[تب عملکرد عامل و نمودارهای تاریخی]
```

Metric Item، Metric Series، Metric Sample، احراز هویت Agent، JobManager، MonitoringScheduler، SQLite/WAL، retention و outbox قبلی بازسازی نشده‌اند. Collector فقط OS را می‌خواند و از دیتابیس آگاه نیست. `EndpointTelemetryCollector` نتیجه‌های بومی را نرمال می‌کند؛ فقط Agent مسئول enqueue/delivery است. لایهٔ تجمیع از MetricStore و inventory موجود می‌خواند.

Agent همچنان یک اسکریپت مستقل با stdlib است. یک worker ثابتِ جمع‌آوری در lifecycle موجود اضافه شده است؛ wake flag درخواست‌های تکراری poll را ادغام می‌کند. Collector جدید در poll اصلی اجرا نمی‌شود، اجرای از دست‌رفته به کارهای تاریخی نامحدود تبدیل نمی‌شود و تحویل همچنان بر عهدهٔ worker نتیجهٔ قبلی است. RAM و Swap یک snapshot مشترک دارند؛ هر دستهٔ CPU، شبکه و Disk I/O نیز snapshot مشترک خود را برای چند متریک استفاده می‌کند.

زیرفرآیندهای بومی از executable ثابت، آرگومان/اسکریپت ثابت، `shell=False`، timeout معمول ۵ تا ۸ ثانیه، stdout محدود به ۲۵۶ KiB و stderr محدود به ۴ KiB استفاده می‌کنند. خروجی PowerShell به UTF-8 تنظیم می‌شود. هیچ فرمان یا اسکریپتی از سرور به این Collectorها داده نمی‌شود. Python قادر به قطع اجباری syscall گیرکردهٔ kernel نیست؛ worker جدا، poll را محافظت می‌کند و shutdown، spool تحت مالکیت worker زنده را نمی‌بندد.

## پلتفرم‌ها و مرز پشتیبانی

Linux: proc/sysfs، statvfs، mount discovery و یک فراخوانی خواندنی systemctl برای allowlist. Windows: APIهای بومی CPU/RAM/uptime/volume/SCM و providerهای داخلی CIM/NetAdapter برای pagefile، Disk I/O و شبکه.

اجرای واقعی روی سخت‌افزار Windows انجام نشده است. ABIهای بومی و خطاها با mock بررسی شده‌اند؛ نام propertyهای NetAdapter با مستندات رسمی Microsoft تطبیق داده شده است. در Windows با بیش از ۶۴ پردازندهٔ منطقی، مصرف CPU کل/هرهسته وقتی گروه کامل قابل اعتماد نباشد unsupported اعلام می‌شود؛ تعداد هسته، uptime یا queue ممکن است همچنان موجود باشند. نبود provider یا property به NULL/unavailable یا permission_denied منجر می‌شود و صفر ساخته نمی‌شود. پلتفرم‌های دیگر Collector unsupported دارند.

## CPU

Linux هشت ستون پایهٔ proc/stat را جمع می‌کند. guest و guest_nice از قبل در user/nice هستند و دوباره جمع نمی‌شوند. درصد مصرف از تفاضل شمارنده‌های معتبر و سهم غیر idle/non-iowait محاسبه می‌شود. idle و iowait جدا هستند. نمونهٔ اول، elapsed غیرمثبت، ورودی خراب یا reset/کاهش component مقدار معتبر تولید نمی‌کند. ترتیب monotonic و baseline معتبر حفظ می‌شود. ستون iowait ناموجود نیز صفر محسوب نمی‌شود.

Load کلیدهای ۱، ۵ و ۱۵ دقیقه‌ای فقط Linux هستند؛ `system.cpu.load` کلید یک دقیقه‌ای بنیاد است. queue ویندوز با کلید مستقل `system.cpu.processor_queue_length` یک gauge تعداد است و Linux load average نیست. GetSystemTimes زمان kernel را شامل idle می‌داند؛ native per-core information فقط با buffer کامل پذیرفته می‌شود.

## RAM و Swap

RAM مصرفی = کل حافظهٔ فیزیکی − حافظهٔ در دسترس. MemAvailable به MemFree ترجیح دارد؛ estimate قدیمی فقط با فیلدهای لازم free/buffers/cache و برچسب `available_estimated` استفاده می‌شود. Windows RAM از GlobalMemoryStatusEx و fallback ثابت CIM گرفته می‌شود.

Swap لینوکس از SwapTotal/SwapFree و Windows pagefile از AllocatedBaseSize/CurrentUsage با دقت MiB است. commit limit ویندوز، ظرفیت pagefile تلقی نمی‌شود. نبود Swap یا ظرفیت صفر، شکست Collector نیست: byteهای معلوم صفر و درصد NULL با `not_configured` گزارش می‌شوند. فیلد ناموجود، مقدار منفی/ناسازگار و خطای دسترسی به مقدار سالم صفر تبدیل نمی‌شوند.

## فایل‌سیستم و Disk I/O

ظرفیت = تعداد block × اندازهٔ fragment. مصرف = کل − تمام blockهای آزاد. available سهم قابل استفادهٔ حساب جمع‌آورنده است؛ فضای رزروشده و quota ممکن است جمع used+available را کمتر از total کنند. ظرفیت صفر درصد ندارد. mountهای ناپدیدشده و خطای permission جلوی سایر منابع را نمی‌گیرند؛ read-only همچنان قابل مشاهده است.

Pseudo/temp/container overlay و filesystemهای remote شناخته‌شده پیش‌فرض حذف‌اند. تنظیمات شامل exclude type/prefix و include صریح هستند. Windows پیش‌فرض فقط fixed drive را می‌خواند؛ removable و remote اختیاری‌اند. مقدار metadata.fstype در Windows فعلاً دستهٔ drive است، نه فرمت NTFS/ReFS.

شمارنده‌های Linux Disk I/O از diskstats، با sector همیشه ۵۱۲ بایتی‌اند. whole device انتخاب می‌شود؛ partition، dm/md، loop/ram/zram و لایه‌های حذف‌شده با دیسک زیرین جمع نمی‌شوند. counterهای Windows از کلاس خام PhysicalDisk هستند؛ نام Persec در provider خام به معنی مقدار محاسبه‌شدهٔ نرخ نیست. زمان read/write/busy برای Windows ادعا نمی‌شود.

## شبکه، نرخ و ظرفیت پیوند

RX/TX bytes، packets، errors و drops تجمعی‌اند. proc/net/dev با sysfs برای فیلدهای ناموجود و وضعیت/speed ترکیب می‌شود. Windows از یک snapshot NetAdapter/Statistics استفاده می‌کند و packet مجموع unicast+multicast+broadcast است؛ property ناموجود به صفر cast نمی‌شود. oper/admin unknown به down تبدیل نمی‌شود.

MetricStore تنها مسیر فعال محاسبهٔ نرخ ذخیره‌شده است. نمونهٔ فعلی، monotonic_seconds، counter_epoch و برای uint64 مقدار دقیق decimal دارد. epoch با restart، reset، قطع مشاهده یا تغییر instance عوض می‌شود. NULL، reset، elapsed نامعتبر یا epoch جدید gap می‌سازد. دو نمونهٔ آخر نرخ فعلی را می‌دهند؛ نرخ قدیمی بعد از reset به‌عنوان نرخ تازه نمایش داده نمی‌شود. نمونه‌های legacy بدون clock/epoch، در صورت امکان با برچسب legacy_utc محاسبه می‌شوند.

نرخ نمونه: تفاوت ۵۰۰٬۰۰۰ byte در ۱۰ ثانیه = ۵۰٬۰۰۰ B/s = ۴۰۰٬۰۰۰ bps. نرخ تاریخی، میانگین بین مشاهده‌های محدودشده در بازه است. SQLite هنوز REAL برای cache عددی دارد؛ metadata.counter_value_decimal تفاضل دقیق uint64 بالاتر از 2^53 را حفظ می‌کند. برای raw total دقیق از همین رشته استفاده شود.

بهره‌برداری تقریبی full-duplex برابر max(RX bps, TX bps)/link bps × ۱۰۰ است. هر دو جهت، نمونهٔ تازه و speed صریحاً قابل اعتماد لازم‌اند. سرعت unknown/asymmetric/virtual/unreliable/stale درصد نمی‌سازد، ۱ Gbps فرض نمی‌شود و مقدار فراتر از ظرفیت به ۱۰۰٪ clamp نمی‌شود.

## منابع و discovery

هویت Series همان `(metric_key, authenticated_agent_id, host_ip, resource_type, resource_name)` است. نام host خالی، نام هسته canonical cpuN و شناسهٔ filesystem hash مسیر/device/fsid یا GUID volume است. نام نمایشی مسیر mount یا حرف drive می‌ماند. رابط Windows از GUID و Linux از index/permanent MAC/device information استفاده می‌کند؛ fallback محدود name فقط هنگام نبود اطلاعات است. IP صرفاً از inventory می‌آید و هویت رابط نیست؛ MAC تصادفی به‌تنهایی Series جدید نمی‌سازد.

منبع Disk، block device منطقی OS یا شمارهٔ disk در Windows است، نه asset با serial سخت‌افزار. generation kernel لینوکس در صورت وجود diskseq/boot information ثبت می‌شود و پیوستگی نرخ را قطع می‌کند. تشخیص تعویض فیزیکی دیسک در همان slot ویندوز هنگام offline بودن کامل نیست. serial سخت‌افزار جمع‌آوری نمی‌شود. حسگر از شناسهٔ device/channel استفاده می‌کند؛ نسبت‌دادن دقیق هر حسگر به CPU/disk تعویق افتاده است.

index/GUID رابط و allowlist محلی سرویس در inventory موجود ذخیره می‌شوند. Metric Seriesهای موجود discovery را نگه می‌دارند؛ دیتابیس یا inventory مستقل اضافه نشده است. مشاهدهٔ موفق، منبع ناپدیدشده را inactive/unavailable می‌کند؛ تاریخچه حذف نمی‌شود. شکست، مقدار فعلی را ناموجود و timestamp آخرین نمونهٔ موفق را حفظ می‌کند.

سقف lifetime پیش‌فرض ۸۱۹۲ Series و ۱۰۲۴ resource در هر Agent است. سقف نوع‌ها: CPU=512، interface/disk/filesystem=128، service/sensor=64، collector=16. سقف جمع‌آوری/نمای فعلی کوچک‌تر است: ۲۵۶ core، ۶۴ interface/disk/filesystem و ۳۲ service/sensor. رسیدن به سقف، ایجاد هویت جدید را اتمیک رد می‌کند؛ history قبلی حذف نمی‌شود.

## سیاست جمع‌آوری و سرویس‌ها

MonitoringScheduler موجود در heartbeat، Metric Itemهای native فعال را به metric_items/metric_intervals تبدیل می‌کند. cadence هر key حفظ می‌شود و یک snapshot برای چند key due کافی است. سیاست در State موجود برای restart آفلاین ذخیره می‌شود. interval مؤثر ۵ تا ۸۶۴۰۰ ثانیه است. CPU/network معمولاً ۱۵، RAM/swap/services معمولاً ۳۰ و filesystem/sensor معمولاً ۶۰ ثانیه‌اند. interval قدیمی disk byteهای بنیاد ۶۰ باقی می‌ماند مگر مدیر آن را تغییر دهد؛ سایر Disk I/Oها معمولاً ۱۵ هستند. status جمع‌آورنده همراه مشاهده می‌آید.

| تنظیم | معنا |
|---|---|
| AGENT_METRICS_ENABLED | پذیرش و تبلیغ قابلیت قبلی |
| AGENT_METRICS_INTERVAL_SECONDS | interval عمومی برای Agent/policy قدیمی |
| METRIC_MAX_PAYLOAD_BYTES | سقف قبلی request؛ پیش‌فرض ۲۶۲۱۴۴ byte |
| AGENT_MONITORED_SERVICES | allowlist صریح سرور؛ پیش‌فرض خالی |
| NETAGENT_MONITORED_SERVICES / run --services | allowlist صریح محلی؛ مجموع حداکثر ۳۲ |
| AGENT_METRIC_MAX_SERIES / AGENT_METRIC_MAX_RESOURCES | سقف lifetime هر عامل |
| ENDPOINT_FS_EXCLUDE_TYPES / ENDPOINT_FS_EXCLUDE_PREFIXES | حذف اضافه |
| ENDPOINT_FS_INCLUDE_TYPES | include صریح، مثلاً overlay |
| ENDPOINT_FS_INCLUDE_REMOTE / ENDPOINT_FS_INCLUDE_REMOVABLE | opt-in ذخیره‌سازی قابل اعمال |

تغییر cadence بدون release جدید از endpoint قبلی انجام می‌شود:

```http
POST /api/admin/v1/metrics/items
Authorization: Bearer <توکن مدیر>
Content-Type: application/json

{"key":"system.disk.io.read_bytes","name":"بایت خوانده‌شدهٔ دیسک","interval_seconds":15}
```

سرویس فقط با allowlist معتبر و خواندنی پایش می‌شود. Windows نام را case-insensitive نرمال می‌کند. RUNNING/STOPPED/START_PENDING/STOP_PENDING/UNKNOWN/UNAVAILABLE از هم جدا هستند؛ UNKNOWN هرگز STOPPED نیست. enabled/manual/static/disabled مستقل‌اند. process enumeration، command line، environment/session، کنترل یا restart سرویس اضافه نشده است.

## telemetry، امنیت و تازگی

agent_id و source از credential معتبر تعیین می‌شوند؛ payload نمی‌تواند هویت دیگری را صاحب Series کند. key باید ثبت‌شده و فعال برای agent_push با type/unit/resource سازگار باشد. عدد finite، range/state معتبر، هویت محدود و timestamp حداکثر ۵ دقیقه جلوتر لازم است. keyed batch اتمیک و receipt به content متصل است. replay همان ack را می‌دهد؛ unkeyed قرارداد partial errors بنیاد را نگه می‌دارد و نمی‌تواند key خودکار بسازد. سرویس باید در allowlist سرور یا inventory معتبر محلی باشد؛ closing observation فقط منبع قبلی متعلق به همان Agent را age out می‌کند.

snapshot بر اساس byte واقعی UTF-8 و سقف ۵۰۰ sample به chunk تقسیم و همهٔ chunkها در outbox قبلی با هم reserve/commit می‌شوند. در نبود ظرفیت، دادهٔ قدیمی حذف نمی‌شود و prefix ناقص ثبت نمی‌شود. snapshot باید در ظرفیت قابل استفادهٔ spool جا شود؛ payload سقف بسیار کوچک همراه منابع فراوان ممکن است نیازمند اصلاح bounds موجود باشد. timestamp و delivery ID پیش از HTTP ثابت می‌مانند؛ retry/restart آن‌ها را تغییر نمی‌دهد. delivery قدیمی cache جدید numeric/text/NULL را بازنویسی نمی‌کند. revocation همچنان تحویل و replay را رد می‌کند.

اگر متریک uptime بومی هرگز نرسیده باشد، uptime معتبر inventory موجود با timestamp و cadence خودش استفاده می‌شود؛ مقدار به زمان فعلی extrapolate نمی‌شود. آخرین مشاهده، آخرین نمونهٔ موفق و stale جدا هستند. stale هر measurement پس از max(۳۰ ثانیه، ۳×interval) تعیین می‌شود. never_collected، unavailable، unsupported، permission_denied، error، not_configured، stale و agent_offline مستقل‌اند. freshness کلی فقط recency مشاهده را نشان می‌دهد و سلامت همهٔ Collectorها را تضمین نمی‌کند.

## API و وضعیت Dashboard

API خواندنی مدیر: `GET /api/dashboard/v1/agents/{agent_id}/performance`، hours از ۱ تا ۱۶۸ (پیش‌فرض ۲۴)، points از ۲ تا ۱۰۰۰ (پیش‌فرض ۲۴۰)، و interface_resource/disk_resource متعلق به همان عامل. latest منابع محدود و تاریخچهٔ یک رابط/دیسک منتخب برگردانده می‌شود. APIهای قبلی metrics/items، metrics/series و metrics/samples نیز باقی‌اند. history آخرین مشاهدهٔ واقعی هر time bucket را بدون interpolation/zero-fill می‌دهد.

نمونهٔ پاسخ جزئی با اعداد ساختگی:

```json
{
  "agent_id":"agt_example","agent_status":"active","freshness":"fresh",
  "last_collected_at":"2026-11-25T08:00:00+00:00",
  "summary":{"cpu_utilization_percent":35.5,"memory_used_percent":60,"swap_used_percent":null},
  "summary_metrics":{"cpu_utilization_percent":{"value_numeric":35.5,"status":"available","unit":"percent","last_success_at":"2026-11-25T08:00:00+00:00"},"swap_used_percent":{"value_numeric":null,"status":"not_configured"}},
  "interfaces":[{"name":"Ethernet","rx_rate_bps":400000,"tx_rate_bps":200000,"link_speed_bps":1000000,"bandwidth_utilization_percent":40}],
  "services":[{"name":"spooler","state":"RUNNING","enabled":"enabled","configured":true}],
  "truncated":false
}
```

### خواندن نمای عملکرد

پنج کارت اول، مصرف پردازنده و تعداد هسته‌های منطقی، RAM، Swap، فایل‌سیستم‌ها و رابط‌ها را نشان می‌دهند. خلاصهٔ ذخیره‌سازی، پرمصرف‌ترین نقطهٔ اتصال و فضای قابل‌استفادهٔ آن را نشان می‌دهد. رنگ نوار ظرفیت با درصد مصرف تغییر می‌کند و معنای آن مصرف فضاست. دیسک‌ها، پارتیشن‌ها و ترافیک رابط‌های مختلف با هم جمع نمی‌شوند. خلاصهٔ شبکه نرخ رابط انتخابی را نشان می‌دهد.

در جدول‌ها می‌توان هر نقطهٔ اتصال، دیسک و رابط را با زمان آخرین مشاهدهٔ موفق بررسی کرد. شبکه نشانی‌های inventory، شاخص، MAC، نوع رابط، وضعیت مدیریتی و عملیاتی، سرعت پیوند، بسته‌ها، خطاها و حذف‌شدن بسته‌ها را در صورت گزارش عامل نشان می‌دهد. برای جزئیات شمارنده‌ها و نمودار، رابط یا دیسک را انتخاب کنید. منبع ناپدیدشده برای مشاهدهٔ تاریخچه قابل انتخاب می‌ماند. ظرفیت با واحد دودویی مانند GiB، گذردهی با B/s یا KiB/s و سرعت پیوند با واحد ده‌دهی مانند Gbit/s نمایش داده می‌شود. شمارندهٔ دقیق بایت در صورت وجود در توضیح مقدار دیده می‌شود. نرخ و IOPS از API می‌آیند و پس از بازنشانی شمارنده تا ثبت جفت نمونهٔ معتبر خالی می‌مانند.

بازه‌های ۱، ۶، ۲۴ ساعت و ۷ روز تا زمان تولید پاسخ ادامه دارند. هر تاریخچه حداکثر ۲۴۰ بازهٔ زمانی دارد. محور زمانی بر پایهٔ UTC است و برچسب‌ها به وقت تهران‌اند. مقدار مفقود یا فاصلهٔ طولانی‌تر از دو بازهٔ نمونه‌برداری و حد کهنگی متریک، خط را قطع می‌کند. کلیدهای جهت‌دار مشاهدهٔ انتخابی را تغییر می‌دهند. برای عامل آفلاین می‌توان با انتخاب بازهٔ بلندتر، آخرین نمونهٔ ذخیره‌شده را دید.

خواندن نرخ و تاریخچه براساس متریک، عامل، نوع و نام منبع با host IP خالی است. شمارنده‌های probe مدیریتی هم‌نام، سری مستقلی دارند.

تب باز هر ۳۰ ثانیه آخرین مقادیر را با `include_history=false` می‌خواند. مقدار پیش‌فرض این پارامتر true است. نمودارها با تغییر انتخاب یا پس از دو دقیقه تازه می‌شوند. فیلد `configured_services` اجتماع مرتب شناسه‌های مجاز هسته و عامل است. سرویس مجاز پیش از اولین مشاهده نیز با زمان و وضعیت خالی در جدول دیده می‌شود. جدول منابع bounded است و در صورت `truncated`، محدود بودن شمارش روی صفحه اعلام می‌شود. این مسیر صفحه‌بندی با offset ندارد.

سلامت جمع‌آوری زمان آخرین ضربان، زمان آخرین نمونه و آخرین جمع‌آوری موفق را جدا نشان می‌دهد. خط تیره برای مقدار ناموجود است و صفرِ اندازه‌گیری‌شده به شکل صفر نمایش داده می‌شود. خطای مجوز، خطای جمع‌آوری، پشتیبانی‌نشدن و جمع‌آوری‌نشدن وضعیت‌های جدا دارند. در قطع موقت API، آخرین پاسخ موفق و زمان آن روی صفحه می‌مانند و می‌توان دوباره تلاش کرد.

migration جدید `013_endpoint_metric_observations`، latest metadata، last successful epoch، index منبع و catalog را به همان schema اضافه می‌کند. migration پیش‌نویس قبلی 012 حفظ شده است. در تست‌ها دیتابیس عملیاتی باز نشده است. محدودیت‌های دیگر: Windows بیش از ۶۴ core، provider اختیاری، fallback هویت دیسک منطقی، cgroup quotas، sensor attribution، سقف lifetime و history محدود/downsampled. Trigger/Problem Engine، correlation/AI gate جدید و remediation خودکار عمداً تعویق افتاده‌اند.

## کاتالوگ متریک‌ها

نام‌های بنیاد حفظ شده‌اند؛ برای spelling پیشنهادیِ _bytes یا _total که همان معنی را دارد alias/Series تکراری ساخته نشده است. numericها gauge و counterها تجمعی‌اند. ستون پشتیبانی، مسیر کد و fixture را توصیف می‌کند و ادعای اجرای واقعی Windows نیست.

| Metric Key | شرح | Unit | Type | Linux | Windows |
|---|---|---|---|---|---|
| `system.cpu.utilization` | مصرف پردازنده | percent | numeric | بومی | بومی؛ تا ۶۴ core |
| `system.cpu.core.utilization_percent` | مصرف هسته پردازنده | percent | numeric | بومی | بومی؛ تا ۶۴ core |
| `system.cpu.logical_cores` | تعداد هسته‌های منطقی | count | numeric | بومی | بومی |
| `system.cpu.idle_percent` | بیکاری پردازنده | percent | numeric | بومی | بومی؛ تا ۶۴ core |
| `system.cpu.iowait_percent` | انتظار I/O پردازنده | percent | numeric | بومی | پشتیبانی نمی‌شود |
| `system.cpu.load` | میانگین بار یک دقیقه‌ای | load | numeric | بومی | پشتیبانی نمی‌شود |
| `system.cpu.load5` | میانگین بار پنج دقیقه‌ای | load | numeric | بومی | پشتیبانی نمی‌شود |
| `system.cpu.load15` | میانگین بار پانزده دقیقه‌ای | load | numeric | بومی | پشتیبانی نمی‌شود |
| `system.cpu.processor_queue_length` | طول صف پردازنده | count | numeric | پشتیبانی نمی‌شود | مشروط به provider داخلی |
| `system.uptime_seconds` | مدت روشن بودن سیستم | seconds | numeric | بومی | بومی |
| `system.memory.total` | کل حافظه RAM | bytes | numeric | بومی | بومی |
| `system.memory.available` | حافظه در دسترس | bytes | numeric | بومی | بومی |
| `system.memory.used_bytes` | حافظه مصرفی | bytes | numeric | بومی | بومی |
| `system.memory.used_percent` | درصد مصرف RAM | percent | numeric | بومی | بومی |
| `system.swap.total_bytes` | ظرفیت Swap یا Pagefile | bytes | numeric | بومی | مشروط به provider داخلی |
| `system.swap.used_bytes` | Swap مصرفی | bytes | numeric | بومی | مشروط به provider داخلی |
| `system.swap.free_bytes` | Swap آزاد | bytes | numeric | بومی | مشروط به provider داخلی |
| `system.swap.used_percent` | درصد مصرف Swap | percent | numeric | بومی | مشروط به provider داخلی |
| `system.disk.filesystem.total_bytes` | ظرفیت فایل‌سیستم | bytes | numeric | بومی | بومی |
| `system.disk.filesystem.used_bytes` | فضای مصرفی فایل‌سیستم | bytes | numeric | بومی | بومی |
| `system.disk.filesystem.available_bytes` | فضای قابل استفاده | bytes | numeric | بومی | بومی |
| `system.disk.filesystem.used_percent` | درصد مصرف فایل‌سیستم | percent | numeric | بومی | بومی |
| `system.disk.io.read_bytes` | بایت خوانده‌شده از دیسک | bytes | counter | بومی | مشروط به provider داخلی |
| `system.disk.io.write_bytes` | بایت نوشته‌شده روی دیسک | bytes | counter | بومی | مشروط به provider داخلی |
| `system.disk.io.read_ops_total` | عملیات خواندن دیسک | count | counter | بومی | مشروط به provider داخلی |
| `system.disk.io.write_ops_total` | عملیات نوشتن دیسک | count | counter | بومی | مشروط به provider داخلی |
| `system.disk.io.read_time_ms_total` | زمان خواندن دیسک | ms | counter | بومی | پشتیبانی نمی‌شود |
| `system.disk.io.write_time_ms_total` | زمان نوشتن دیسک | ms | counter | بومی | پشتیبانی نمی‌شود |
| `system.disk.io.busy_time_ms_total` | زمان مشغولی دیسک | ms | counter | بومی | پشتیبانی نمی‌شود |
| `network.interface.rx_bytes` | بایت دریافت‌شده | bytes | counter | بومی | مشروط به provider داخلی |
| `network.interface.tx_bytes` | بایت ارسال‌شده | bytes | counter | بومی | مشروط به provider داخلی |
| `network.interface.rx_packets` | بسته دریافت‌شده | packets | counter | بومی | مشروط به provider داخلی |
| `network.interface.tx_packets` | بسته ارسال‌شده | packets | counter | بومی | مشروط به provider داخلی |
| `network.interface.rx_errors_total` | خطای دریافت | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.tx_errors_total` | خطای ارسال | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.rx_dropped_total` | بسته حذف‌شده در دریافت | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.tx_dropped_total` | بسته حذف‌شده در ارسال | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.errors` | مجموع خطاهای رابط | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.drops` | مجموع حذف بسته رابط | count | counter | بومی | مشروط به provider داخلی |
| `network.interface.link_speed` | سرعت پیوند به Mbps | mbps | numeric | بومی | مشروط به provider داخلی |
| `network.interface.link_speed_bps` | سرعت پیوند به bps | bps | numeric | بومی | مشروط به provider داخلی |
| `network.interface.oper_state` | وضعیت عملیاتی رابط | state | state | بومی | مشروط به provider داخلی |
| `network.interface.admin_state` | وضعیت اداری رابط | state | state | بومی | مشروط به provider داخلی |
| `system.service.status` | وضعیت سرویس | state | state | allowlist صریح | allowlist صریح |
| `system.service.enabled` | راه‌اندازی سرویس | state | state | allowlist صریح | allowlist صریح |
| `system.sensor.temperature_celsius` | دمای حسگر | celsius | numeric | حسگر خواندنی، اختیاری | پشتیبانی نمی‌شود |
| `system.collector.status` | وضعیت جمع‌آورنده | state | state | بومی | بومی |
