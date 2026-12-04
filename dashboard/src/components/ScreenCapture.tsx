import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, getToken } from "../lib/api";
import { faNum } from "../lib/format";
import { Card, Dialog } from "./ui";
import "../styles/screenshot.css";

type Phase = "idle" | "requested" | "running" | "done" | "error";

export default function ScreenCapture({ agentId }: { agentId: string }) {
  const [phase, setPhase] = useState<Phase>("idle");
  const [message, setMessage] = useState<string | null>(null);
  const [image, setImage] = useState<{ url: string; bytes: number } | null>(null);
  const [viewer, setViewer] = useState(false);
  const [originalSize, setOriginalSize] = useState(false);
  const [dimensions, setDimensions] = useState<{ width: number; height: number } | null>(null);
  const active = useRef<AbortController | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  const imageUrl = useRef<string>();

  useEffect(() => {
    setPhase("idle");
    setViewer(false);
    setDimensions(null);
    setImage(null);
    setMessage(null);
    return () => {
      active.current?.abort();
      active.current = null;
      clearTimeout(timer.current);
      if (imageUrl.current) URL.revokeObjectURL(imageUrl.current);
      imageUrl.current = undefined;
    };
  }, [agentId]);

  const capture = useCallback(async () => {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const { signal } = controller;
    const finish = () => { if (active.current === controller) active.current = null; };
    const failed = (error: unknown) => {
      if (signal.aborted) return;
      finish();
      setPhase("error");
      setMessage(error instanceof Error ? error.message : "خطای ناشناخته");
    };
    setPhase("requested");
    setViewer(false);
    setDimensions(null);
    setMessage(null);
    if (imageUrl.current) {
      URL.revokeObjectURL(imageUrl.current);
      imageUrl.current = undefined;
      setImage(null);
    }
    try {
      const { task_id } = await api.post<{ task_id: string }>(
        `/api/admin/v1/agents/${agentId}/screenshot`, undefined, { signal },
      );
      if (signal.aborted) return;
      setPhase("running");
      setMessage("درخواست ثبت شد؛ در انتظار دریافت عامل…");
      const deadline = Date.now() + 330_000;
      let delay = 1000;
      const tick = async () => {
        if (signal.aborted) return;
        if (Date.now() >= deadline) return failed(new Error("مهلت انتظار برای تصویر به پایان رسید."));
        let status;
        if (!document.hidden) {
          try {
            status = await api.get<{ status: string; error?: string }>(
              `/api/admin/v1/tasks/${task_id}?compact=true`, { signal },
            );
          } catch (error) {
            if (error instanceof ApiError && error.status > 0 && error.status < 500 && error.status !== 429) {
              return failed(error);
            }
            if (!signal.aborted) setMessage("ارتباط با سرور موقتاً قطع شد؛ تلاش دوباره…");
          }
        }
        if (signal.aborted) return;
        if (status?.status === "succeeded") {
          try {
            const response = await fetch(`/api/admin/v1/agents/${agentId}/screenshot/${task_id}`, {
              signal,
              cache: "no-store",
              headers: { Authorization: `Bearer ${getToken()}` },
            });
            if (!response.ok) {
              const detail = await response.json().catch(() => ({}));
              throw new Error(String(detail.detail ?? `API ${response.status}`));
            }
            const blob = await response.blob();
            if (signal.aborted) return;
            imageUrl.current = URL.createObjectURL(blob);
            setImage({ url: imageUrl.current, bytes: blob.size });
            setMessage(null);
            setPhase("done");
            finish();
          } catch (error) { failed(error); }
          return;
        }
        if (status && ["failed", "expired", "cancelled"].includes(status.status)) {
          return failed(new Error(status.error ?? `وضعیت تسک ${status.status}`));
        }
        if (status?.status === "dispatched") setMessage("عامل تسک را دریافت کرد؛ در انتظار تصویر…");
        timer.current = setTimeout(tick, delay);
        delay = Math.min(4000, delay * 1.5);
      };
      void tick();
    } catch (error) { failed(error); }
  }, [agentId]);

  return (
    <Card
      title="تصویر صفحهٔ عامل"
      extra={<span className="badge badge-warn">حساس</span>}
    >
      <div className="small" style={{ lineHeight: 1.9, marginBottom: 12 }}>
        درخواست یک‌باره‌ی تصویر از <b className="technical">{agentId}</b>. فقط با فعال‌بودن
        صریح قابلیت روی عامل (<code className="technical">--allow-screenshot</code>) و سرور
        (<code className="technical">ALLOW_ADMIN_SCREENSHOT</code>). عامل به یک نشست گرافیکی قابل دسترس نیاز دارد.
      </div>
      <div className="row" style={{ gap: 10 }}>
        <button className="btn" disabled={phase === "requested" || phase === "running"}
          onClick={() => { void capture(); }}>
          {phase === "running" ? "در حال دریافت…" : "دریافت تصویر صفحه"}
        </button>
        {phase === "running" && <span className="badge badge-accent"><span className="dot pulse" />در انتظار عامل</span>}
        {phase === "error" && <span className="badge badge-danger">ناموفق</span>}
      </div>
      {message && (
        <div className="small" style={{ marginTop: 8, color: phase === "error" ? "var(--danger)" : "var(--text-2)" }}>
          {message}
        </div>
      )}
      {image && (
        <div className="screenshot-preview">
          <button className="screenshot-preview-button" type="button" aria-label="باز کردن تصویر در نمایشگر بزرگ"
            onClick={() => { setOriginalSize(false); setViewer(true); }}>
            <img src={image.url} alt="تصویر صفحه‌ی endpoint"
              onLoad={({ currentTarget }) => setDimensions({ width: currentTarget.naturalWidth, height: currentTarget.naturalHeight })} />
          </button>
          <div className="row wrap small muted">
            {dimensions && <bdi>{dimensions.width} × {dimensions.height}</bdi>}
            <span>{faNum(Math.round(image.bytes / 1024))} KB</span>
            <a className="btn ghost sm" href={image.url} download="endpoint-screenshot.png">بارگیری PNG</a>
          </div>
          {viewer && <Dialog title="تصویر صفحهٔ عامل" className="screenshot-dialog" onClose={() => setViewer(false)}>
            <button className="btn sm" onClick={() => setOriginalSize(value => !value)}>
              {originalSize ? "اندازه متناسب با پنجره" : "اندازه اصلی (۱:۱)"}
            </button>
            <div className="screenshot-canvas" dir="ltr" tabIndex={0} aria-label="ناحیهٔ پیمایش تصویر">
              <img className={originalSize ? "original-size" : ""} src={image.url} alt="تصویر بزرگ صفحهٔ عامل" />
            </div>
          </Dialog>}
        </div>
      )}
    </Card>
  );
}
