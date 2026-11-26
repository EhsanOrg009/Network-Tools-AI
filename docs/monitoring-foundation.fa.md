# بنیاد پایش و مشاهده‌پذیری رویدادها

این فاز، زیرساخت بومی NetworkTools-ai را روی SQLite/WAL موجود تکمیل می‌کند. Zabbix فقط مرجع مفهومی است و نصب، اتصال یا وابستگی اجرایی آن اضافه نشده است. قابلیت‌های این فاز، آماده‌سازی برای Event Intelligence هستند؛ سیاست فعلی تحلیل امنیت و تصمیم مدیر دربارهٔ تحلیل خودکار حفظ شده‌اند.

| قابلیت | وضعیت | آنچه اکنون قابل استفاده است |
|---|---|---|
| Metric Engine و ذخیره‌ساز SQLite | Fully implemented | کاتالوگ، سری منابع، نمونهٔ نوع‌دار، آخرین مقدار، پرس‌وجو و رسید تحویل |
| Scheduler عمومی | Fully implemented | زمان‌بندی پایدار، JobManager مشترک، سقف اجرا، جلوگیری از همپوشانی، retry و توقف |
| قرارداد telemetry عامل | Fully implemented | احراز هویت ثبت‌نام‌شده، شناسهٔ ثابت دسته، buffering آفلاین و ACK معتبر |
| کلکتورهای سخت‌افزاری عامل | Partially implemented | RAM، load لینوکس و شمارنده‌های موجود رابط‌ها؛ سایر کلکتورها کامل نیستند |
| مشاهده‌پذیری Event و AI | Fully implemented | شمارندهٔ پایدار، فرکانس زمانی، تکرار معنایی خواندنی، مصرف واقعی مدل و سن صف |
| بنیاد retention امن | Fully implemented | preview، تأیید صریح مدیر، دسته‌های محدود، حفاظت شواهد و Audit اتمیک |
| backend تخصصی سری زمانی | Designed but not implemented | مرز `MetricStore` آماده است؛ adapter و هماهنگی delivery/retention آینده لازم‌اند |
| Aggregation، Correlation و gating معنایی جدید | Intentionally postponed | ادغام یا حذف رویداد، محدودسازی معنایی AI و مدیریت خودمختار جدید اضافه نشده‌اند |

**معماری متریک.** Metric Item مشخص می‌کند چه چیزی سنجیده شود: کلید پایدار، نام، نوع، واحد، فاصلهٔ پیشنهادی، منبع جمع‌آوری ترجیحی، نوع منبع و metadata. کاتالوگ اولیه ۱۹ تعریف برای CPU، حافظه، swap، دیسک، رابط شبکه، وضعیت سرویس و ICMP دارد. وجود تعریف، به معنی وجود کلکتور آن نیست. برای کلید ناشناختهٔ معتبر، fallback عددی ممکن است ساخته شود؛ متریک سفارشی text/state باید پیش از دریافت مقدار تعریف شود. item غیرفعال نمونهٔ تازه نمی‌پذیرد. پس از پذیرش telemetry، نوع و واحد ثابت می‌مانند، حتی اگر history نمونه‌ها پاک شده باشد؛ برای معنی یا واحد تازه باید کلید تازه تعریف کرد.

هویت Metric Series برابر `(metric_key, agent_id, host_ip, resource_type, resource_name)` است. unique index، حالت NULL شناسهٔ عامل یا میزبان را نیز پوشش می‌دهد. بنابراین `eth0` و `eth1` یا دیسک‌ها، filesystemها، سرویس‌ها و منابع CPU مختلف سری مستقل دارند. فرستنده باید نوع/نام منبع و هویت دستگاه را درست مشخص کند. `collection_source` اطلاعات ترجیحی جمع‌آوری است و مجوز اجرای شبکه ایجاد نمی‌کند.

کلید خارجی `metric_series.agent_id → endpoint_agents.id` برقرار است. API عامل تنها credential اختصاصی صادرشده در enrollment را می‌پذیرد؛ توکن مدیر عامل محسوب نمی‌شود و credential باطل‌شده حق ارسال یا replay ندارد. جمع‌آورندهٔ سرور می‌تواند `agent_id=NULL` و `host_ip` عددی داشته باشد. عامل ساختگی برای رفع خطای constraint ایجاد نمی‌شود و telemetry پیش از enrollment پشتیبانی نشده است. کلید خارجی مستقل `agent_result_receipts` حفظ شده است.

Metric Sample زمان UTC به صورت epoch و ISO نرمال‌شده، مقدار عددی/متنی، source و metadata دارد. ISO بدون timezone، UTC محسوب می‌شود. زمان خراب، epoch غیرمحدود/خارج از محدودهٔ datetime و اختلاف دو زمان صریح رد می‌شوند. numeric/counter/rate/gauge باید عدد محدود باشند؛ counter منفی پذیرفته نمی‌شود. text صفرهای ابتدایی را حفظ می‌کند؛ state بولی می‌تواند نمایش عددی و متنی داشته باشد. `value_numeric`/`value_text` صریح بر `value` عمومی اولویت دارند. NULL یک نمونهٔ پذیرفته‌شدهٔ با مقدار نامعلوم است. سقف metadata برابر ۱۶ KiB و سقف متن ۴۰۹۶ کاراکتر است.

**معنای آخرین مقدار.** `first_seen_at` زمان ایجاد سری است؛ `last_epoch=NULL` یعنی هنوز نمونه‌ای پذیرفته نشده است، حتی اگر `last_seen_at` پیش از اولین نمونه placeholder ایجاد سری را نشان دهد. UPDATE اتمیک فقط شرط `last_epoch IS NULL OR last_epoch <= sample_epoch` را دارد. مقدار NULL، دلیل مجازبودن overwrite با نمونهٔ قدیمی نیست.

| ترتیب | رفتار |
|---|---|
| ایجاد سری در ۱۰:۰۰:۰۵ | هنوز timestamp نمونه‌ای وجود ندارد |
| اولین نمونه در ۱۰:۰۰:۰۴ | پذیرفته و آخرین مقدار می‌شود |
| نمونهٔ دوم در ۱۰:۰۰:۱۰ | آخرین مقدار را جایگزین می‌کند |
| نمونهٔ سوم در ۱۰:۰۰:۰۸ | فقط وارد history می‌شود |
| timestamp برابر | آخرین submission پذیرفته‌شده برنده است |
| نمونهٔ جدیدتر با مقدار NULL | timestamp و مقدار نامعلوم حفظ می‌شوند؛ نمونهٔ قدیمی جایگزینشان نمی‌کند |

نمونه‌ها در history نگه داشته می‌شوند؛ مرتب‌سازی timestamp برابر با ID نزولی، با cache سازگار است. retention نمونه‌ها، خود سری و cache آخرین مقدار را حذف نمی‌کند. ingestion هم‌زمان در مدل تک‌پردازه و connection مشترک با lock و transaction هماهنگ می‌شود.

**قرارداد عامل.** `POST /api/agent/v1/metrics` بین ۱ تا ۵۰۰ نمونه می‌پذیرد و سقف پیش‌فرض body پیش از JSON parsing برابر ۲۵۶ KiB است. سرور `agent_id` را از credential تعیین و `source=agent` را اعمال می‌کند؛ شناسه یا IP ارسالی در body نمی‌تواند هویت عامل دیگری بسازد.

```json
{
  "delivery_id": "met_example_01",
  "samples": [
    {
      "metric_key": "network.interface.rx_bytes",
      "resource_type": "interface",
      "resource_name": "eth0",
      "value_numeric": 1024500,
      "timestamp": "2026-11-23T09:00:00+00:00"
    }
  ]
}
```

دستهٔ دارای `delivery_id`، نمونه‌ها، cache و رسید فشرده را در یک transaction ثبت می‌کند. دستهٔ نامعتبر کاملاً rollback می‌شود و ACK ندارد. تکرار همان شناسه/محتوا، ACK قبلی را بدون ثبت دوباره برمی‌گرداند؛ این تضمین پس از گم‌شدن پاسخ HTTP و retention نمونه‌ها هم باقی می‌ماند. محتوای متفاوت با همان شناسه برای همان عامل، ۴۰۹ می‌گیرد. ACK دقیقاً `status=stored`، `agent_id` معتبر و `delivery_id` مربوط را دارد. caller بدون شناسه، قرارداد خطای جداگانهٔ هر نمونه (`stored/series_updated/errors`) را دارد و باید errors را بررسی کند؛ dedup تحویل برای آن تضمین نشده است.

اعتبارنامهٔ نامعتبر/باطل ۴۰۱ یا ۴۰۳، دریافت غیرفعال یا شناسهٔ متعارض ۴۰۹، body بزرگ ۴۱۳ و ورودی نامعتبر ۴۲۲ می‌گیرند. ورودی NaN/Infinity در پاسخ خطای اعتبارسنجی به شکل تشخیصی قابل تبدیل به JSON نمایش داده می‌شود و هیچ مقدار غیرمحدودی به عنوان نمونه پذیرفته نمی‌شود. API مدیر می‌تواند مشاهدهٔ سمت سرور را ثبت کند؛ source پیش‌فرض آن `admin` است و حذف/تغییر هویت خارج از قواعد FK مجاز نیست.

عامل تک‌فایلی همان `ResultSpool` خصوصی و worker تحویل موجود را توسعه می‌دهد. timestamp و شناسه قبل از HTTP ثابت می‌شوند؛ دستهٔ تأییدنشده پس از restart حذف یا expire نمی‌شود؛ retry با backoff محدود است و فقط ACK منطبق، payload را حذف می‌کند. سقف telemetry برای نتایج تسک جا باقی می‌گذارد؛ هنگام پرشدن، جمع‌آوری متوقف می‌شود و دادهٔ pending دور ریخته نمی‌شود. workflow enrollment، امضای تسک‌ها، inventory و traffic اختیاری باقی مانده‌اند و scheduler/worker مستقل تازه برای عامل ایجاد نشده است.

Heartbeat اکنون `metrics_enabled`، `metrics_interval_seconds` و `max_metric_payload_bytes` را اعلام می‌کند. سرور قدیمی بدون این اعلان، جمع‌آوری خودکار متریک را فعال نمی‌کند. capability اعلام‌شدهٔ قبلی می‌تواند پس از restart آفلاین، buffering را ادامه دهد. `--disable-metrics` جمع‌آوری خودکار محلی را خاموش می‌کند؛ `--metrics-interval` فاصلهٔ اولیه است و مرکز می‌تواند آن را تنظیم کند. RAM و شمارنده‌های رابط از helperهای مشترک inventory/traffic استفاده می‌کنند. درصد CPU از خواندن تک‌نمونهٔ `/proc/stat` ساخته نمی‌شود؛ load اندازه‌گیری جداگانه است. در ویندوز فعلاً RAM و byte counterها موجودند؛ سایر counterها فقط در صورت موجودبودن گزارش می‌شوند.

**Scheduler.** یک `MonitoringScheduler` تحت مالکیت app از همان `JobManager` استفاده می‌کند. handlerهای داخلی `server_icmp` و `synthetic` هستند. ICMP به `ping` محدود و دارای بررسی scope موجود وصل است و latency/loss واقعی را می‌نویسد؛ نبود ابزار موفقیت ساختگی تولید نمی‌کند. synthetic با source و هویت منبع جدا علامت می‌خورد و شاهد سلامت دستگاه واقعی نیست. نوع دیگر فقط پس از `register_handler()` قابل استفاده است؛ handler عامل/تسک، TCP و SNMP فعلاً extension point هستند.

برنامهٔ پایدار شامل keyها، interval، due time، وضعیت/خطای اجرا، retry count، run token و job ID است. due loop و اجرای دستی همان claim و سقف queued/running را دارند. تا خروج واقعی callable، timeout یا cancelled شدن رکورد JobManager قفل همپوشانی را آزاد نمی‌کند. نوبت بعدی از پایان اجرا محاسبه می‌شود و فاصله‌های ازدست‌رفته دوباره پشت سر هم اجرا نمی‌شوند. خطا retry محدود دارد و موفقیت شمارنده را صفر می‌کند. صف پر و شکست ingestion ثبت می‌شوند؛ خروجی نامعتبر collector به عنوان موفقیت مخفی نمی‌شود.

در startup، claim نیمه‌تمام interrupted می‌شود و یک فاصلهٔ عادی تا اجرا باقی می‌ماند. توقف، پذیرش را قطع و cancellation همکارانه را بدون انتظار برای بازیابی ذخیره‌سازی claim ارسال می‌کند؛ join خارج از lock انجام می‌شود و نتیجهٔ پایان workerها مشخص است. دیتابیس تنها پس از توقف همهٔ مالکان بسته می‌شود. handler سفارشی باید timeout و checkpoint داشته باشد؛ thread نامحدود پایتون قابل قطع اجباری امن نیست. چند پردازهٔ مستقل ASGI یا scheduler توزیع‌شده پشتیبانی نشده‌اند.

interval کاتالوگ توصیه است؛ cadence عامل فعلاً کلی است و cadence زمان‌بندی‌شده متعلق به هر schedule است. مجموعهٔ keyهای مختلف می‌تواند scheduleهای جدا با فاصلهٔ متفاوت داشته باشد. planner جدا برای هر item عامل به فاز بعد موکول شده است. service قابلیت update دارد؛ HTTP فعلی create/list/run/delete را عرضه می‌کند. حذف schedule نوبت‌های آینده را برمی‌دارد و collector شروع‌شده ممکن است تکمیل شود.

**آمار Event و AI.** مسیر مدیر `GET /api/dashboard/v1/event-stats` تعداد رکوردهای موجود، تفکیک event_type، signature_id و severity، ۲۴ bucket فرکانس UTC و گروه‌های تکرار خواندنی بر پایهٔ `(signature_id, src_ip, severity)` را برمی‌گرداند. فرکانس از timestamp معتبر رویداد و ingestion bucket از زمان رسیدگی سرور استفاده می‌کند. duplicate دقیقِ ردشده با چند هشدار مستقل ولی مشابه یکی نیست؛ dedup دقیق موجود حفظ شده است.

pollهای commit‌شدهٔ EVE در همان transaction رویدادها و cursor، یک bucket ساعتی و شمارنده‌های lifetime پایدار را به‌روز می‌کنند. reopen آن‌ها را صفر نمی‌کند و حذف bucket قدیمی، جمع lifetime را از بین نمی‌برد. تاریخ شروع instrumentation گزارش می‌شود؛ duplicateهای پیش از آن تخمین زده نمی‌شوند. `events.total` تعداد رکوردهای نگه‌داشته‌شده است، در حالی که `lifetime_events_ingested` شمارش ingestion ثبت‌شده از شروع tracking است.

آمار AI از `ai_activity` و callback واقعی استفاده می‌کند. یک trace یک activity attempt است و batch می‌تواند چند هشدار داشته باشد. `MODEL_CALL_STARTED` پس از عبور از lock/cooldown و پیش از فراخوانی provider ثبت می‌شود؛ busy بدون ارسال، model call محسوب نمی‌شود. fallback از stream خالی به درخواست معمولی دو فراخوانی و مصرف واقعی هرکدام را ثبت می‌کند. `ANALYSIS_DEFERRED` تصمیم retry موجود را مشخص می‌کند؛ سیاست یا رفتار وضعیت‌های صف/فعالیت تغییر داده نشده است. دو milestone جدید در داشبورد برچسب فارسی دارند.

شمارنده‌های پایدار، single-alert/batch/other، نتیجه و duration فعالیت را جدا می‌کنند و از شروع instrumentation جدید هستند. اطلاعات تاریخی موجود در بخش جدا نشان داده می‌شود؛ model-call count تاریخی نامعلوم است. prompt/completion فقط در صورت ارائهٔ واقعی جمع می‌شوند؛ نبود داده NULL است. total token فقط از جفت کامل prompt/completion به دست می‌آید و coverage و partial flag، ناقص‌بودن حسابداری را روشن می‌کنند. stage پایان یا close تکراری مصرف را دوباره نمی‌شمارد.

depth و سن قدیمی‌ترین کار، intake پایدار و failure قابل retry را شامل می‌شوند؛ processing جدا گزارش می‌شود. وضعیت‌های per-alert از queue باقی مانده‌اند. یک فراخوانی مشترک برای چند عضوِ یک گروه یک بار شمرده می‌شود و reference موجود `alert_id` استفاده می‌شود. این آمار هیچ هشدار یا درخواست تحلیل را merge، suppress یا gate نمی‌کند. [سیاست فعلی تحلیل امنیت](security-ai-policy.fa.md) مرجع کنترل خودکار/دستی باقی است.

**تنظیمات.** تنظیمات محیطی جدید در جدول زیر هستند؛ `JOB_WORKERS`، `JOB_QUEUE_SIZE`، `JOB_TIMEOUT_SECONDS` و `JOB_SHUTDOWN_SECONDS` قبلی همان pool مشترک را کنترل می‌کنند. تنظیم item و schedule در SQLite پایدار است.

| تنظیم | پیش‌فرض | کاربرد |
|---|---|---|
| `AGENT_METRICS_ENABLED` | true | دریافت و اعلان telemetry |
| `AGENT_METRICS_INTERVAL_SECONDS` | 60 | cadence عامل، ۵ تا ۸۶۴۰۰ ثانیه |
| `METRIC_MAX_PAYLOAD_BYTES` | 262144 | سقف درخواست نمونه، ۴ KiB تا ۴ MiB |
| `MONITORING_SCHEDULER_ENABLED` | true | شروع loop دوره‌ای؛ اجرای دستی مدیر صریح است |
| `MONITORING_SCHEDULER_POLL_SECONDS` | 5 | polling بین ۰٫۱ تا ۳۰۰ ثانیه |
| `MONITORING_SCHEDULER_MAX_JOBS` | 4 | سقف scheduleهای queued/running |
| `OBSERVABILITY_BUCKET_HOURS` | 2160 | نگه‌داری bucket بین ۲۴ تا ۸۷۶۰ ساعت؛ lifetime محفوظ است |

**Housekeeping امن.** retention در این فاز عملیات مدیر است؛ وظیفهٔ خودکار حذف شواهد خام ساخته نشده است. `/api/admin/v1/retention/preview` همیشه dry run است. `/api/admin/v1/retention/apply` به credential مدیر و boolean واقعی `confirmed=true` و `dry_run=false` نیاز دارد؛ فیلد سیاست ناشناخته پذیرفته نمی‌شود.

| سیاست | پیش‌فرض | دادهٔ مجاز |
|---|---|---|
| `keep_non_alert_events_days` | null | opt-in برای رویداد غیرهشدار قدیمی، با استثنای alert-class، reference هشدار، flow مربوط و JSON خراب |
| `keep_metric_samples_days` | 30 | نمونهٔ قدیمی؛ سری/cache/رسیدها محفوظ |
| `keep_finished_background_jobs_days` | 14 | کار `monitoring` پایان‌یافته بدون claim فعال؛ investigation و سایر کارها محفوظ |
| `keep_ai_activity_records` | 1000 | trace عملیاتی پایان‌یافته و بدون reference؛ امنیتی/مرتبط/زنده محفوظ |
| `batch_size` | 500 | حداکثر ۱ تا ۲۰۰۰ حذف در هر دسته/گروه |
| `max_batches` | 1 | حداکثر ۱ تا ۱۰ دسته در هر گروه/درخواست |

NULL هر دسته را غیرفعال می‌کند. cutoff مشترک، حذف‌های محدود و Audit موفق در یک transaction هستند؛ خطای cleanup یا Audit حذف را rollback می‌کند. Audit شکست جداگانه تلاش می‌شود و خطا پنهان نمی‌شود. نتیجه run ID، duration، تعداد حذف/باقی‌مانده و `more_eligible` دارد؛ درخواست بعد از restart می‌تواند ردیف‌های باقی‌مانده را ادامه دهد. preview شمارش لحظه‌ای است و lock یا مجوز حذف برای آینده نیست.

alerts، JSON خام هشدار، context همان flow، تحلیل/تاریخچهٔ امنیت، investigations، trace دارای reference، audit، هویت عامل و receipt هدف cleanup نیستند. نگه‌داری موجود inventory/traffic مستقل باقی است. JSON خام به‌صورت پیش‌فرض حذف یا compact نمی‌شود و VACUUM انجام نشده است؛ صفحهٔ آزاد بعداً قابل استفاده است. prune محدود activity عملیاتی، با حفاظت جدید دادهٔ زنده/مرتبط ادامه دارد. شواهد محافظت‌شده، سری‌ها/کاتالوگ و receipt tombstoneها هنوز می‌توانند رشد کنند؛ lifecycle آن‌ها و هر حذف تاریخی آینده نیازمند طراحی و تأیید صریح جدا هستند.

**مهاجرت.** migrationها مرتب، دارای marker و transaction با rollback هستند. `005_monitoring_foundation` جدول‌ها و کاتالوگ و `006_metric_series_integrity` FK عامل، timestamp nullable و identity یکتا را برقرار می‌کنند. در SQLite فقط جدول سری در صورت نیاز rebuild می‌شود؛ ID، reference نمونه‌ها و high-water mark مربوط به AUTOINCREMENT حفظ می‌شوند. orphan یا سری تکراری upgrade را برای بررسی صریح متوقف می‌کند؛ نه حذف/merge خودکار انجام می‌شود و نه عامل فرضی ساخته می‌شود. `foreign_key_check` انجام و FK enforcement پیش از workerها روشن می‌شود.

مهاجرت‌های `007_metric_delivery_receipts`، `008_monitoring_schedule_jobs`، `009_bounded_observability`، `010_metric_latest_sample_repair` و `011_housekeeping_evidence_index` رسید، فیلد اجرا، شمارنده، اصلاح cache و index flow را می‌افزایند. marker جدأ `010` نصب دارای schema nullable از migration قبلی را نیز اصلاح می‌کند؛ ویرایش فایل migration اعمال‌شده به‌تنهایی جدول موجود را اصلاح نمی‌کند. cache از جدیدترین نمونهٔ واقعی و ID برای timestamp برابر بازسازی می‌شود؛ cache پس از prune history حفظ می‌شود. NULL legacy بدون history پذیرفته‌شده، timestamp نمونه را از زمان ایجاد اثبات نمی‌کند. raw JSON و رکوردهای شواهد دست‌نخورده می‌مانند. اعتبارسنجی توسعه فقط روی دیتابیس موقت است و دیتابیس اپراتور باز نمی‌شود.

**محدودیت و فاز بعد.** عدد SQLite REAL برای counter بسیار بزرگ بعد از 2^53 دقت صحیح کامل تضمین نمی‌کند. query فعلی ردیف‌های اخیر محدود دارد و rollup/downsampling کامل نیست. planner هر item عامل، cardinality quota، scheduler توزیع‌شده، pending telemetry، کلکتور CPU/swap/disk/service/device پیشرفته، handler SNMP/TCP، داشبورد سخت‌افزار، Event Aggregation، Incident Correlation، gating معنایی و مدیریت خودمختار جدید به این فاز تعلق ندارند. backend آینده باید قواعد latest value، delivery، احراز هویت و حفاظت شواهد را حفظ کند.

**اعتبارسنجی.** از ریشهٔ پروژه:

تراکنش نوشتن پیش از خواندن وضعیت قابل تغییر، `BEGIN IMMEDIATE` را رزرو می‌کند تا ارتقای snapshot در WAL با connection دیگر تعارض فوری نداشته باشد. سرویس‌های app در fixture به یک connection وصل‌اند و رقابت دو connection نیز آزمون شده است. در working tree تأییدشدهٔ ۲۰۲۶-۱۱-۲۳، Python برابر **۶۶۶ passed و ۴ skipped** (opt-in زندهٔ Ollama)، مجموعهٔ متمرکز متریک/رویداد/retention برابر **۵۸ passed** و داشبورد برابر **۷۰ passed در ۱۴ فایل** بود؛ build داشبورد موفق شد.

```bash
.venv/bin/python -m pytest -q tests/test_metric_engine.py tests/test_event_observability.py tests/test_retention.py
.venv/bin/python -m pytest -q
```

در `dashboard/` فرمان‌های `npm test` و `npm run build` اجرا می‌شوند. در checkout تازه، build باید پیش از مجموعهٔ کامل Python انجام شود، چون یک آزمون موجود سیاست امنیت، مسیر SPA ساخته‌شده را می‌خواند. pytest پیش‌فرض فقط `tests/` همین پروژه را جمع می‌کند و پروژهٔ مستقل داخل workspace نادیده‌گرفته‌شدهٔ `data/codex-work/` جزو مجموعه نیست. دیتابیس‌ها موقت، providerها ساختگی و probeها mock هستند؛ آزمون زندهٔ Ollama فقط با opt-in قبلی اجرا می‌شود و اسکن واقعی نیاز نیست.

[نسخهٔ انگلیسی](monitoring-foundation.md) جزئیات همین قرارداد را ارائه می‌کند.

فاز بعدی، جمع‌آورنده‌های بومی، سقف‌های هر منبع، تاریخچه و تب عملکرد را در همین معماری تکمیل می‌کند. [پایش پیشرفتهٔ Endpoint](endpoint-monitoring.fa.md)
