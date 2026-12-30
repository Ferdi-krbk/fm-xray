import {
  type ComponentProps,
  useState,
  useEffect,
  useRef,
  type MouseEvent,
} from "react";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import { AnimatePresence, motion, MotionConfig } from "framer-motion";
import {
  Scan,
  ScanSearch,
  FileUp,
  File,
  Sun,
  Moon,
  Palette,
  Settings2,
  X,
  Minus,
  Square,
  Copy,
  Check,
  ChevronDown,
  ChevronLeft,
  Download,
  FolderOpen,
  History,
  Box,
  ShieldCheck,
  ShieldAlert,
  Network,
  Crosshair,
  Workflow,
  Fingerprint,
  Trash2,
  BadgeCheck,
  LockKeyhole,
  ArrowUpRight,
  Timer,
  Globe2,
  LoaderCircle,
} from "lucide-react";
import { host, send, words, type Result } from "./model";
import "./index.css";

function Pill({ className = "", ...props }: ComponentProps<"button">) {
  return (
    <button
      className={"pill-glass-hover rounded-full " + className}
      {...props}
    />
  );
}
const spring = { type: "spring" as const, stiffness: 440, damping: 32 };
const pop = {
  initial: { opacity: 0, scale: 0.94, y: 5 },
  animate: { opacity: 1, scale: 1, y: 0 },
  exit: { opacity: 0, scale: 0.95, y: 4 },
  transition: spring,
};
const accents = [
  "#ff2e93",
  "#e34939",
  "#bd6300",
  "#008469",
  "#007aff",
  "#6558d3",
  "#545d72",
];
type Report = Result & { time: number; id: number };
const bytes = (n: number) =>
  n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KB"
      : (n / 1048576).toFixed(2) + " MB";
type T = (en: string, tr: string) => string;
function verdict(r: Result, t: T, short = false) {
  if (r.verdict.level === "Malicious")
    return short
      ? t("Danger", "Tehlike")
      : r.verdict.findings.some((f) => f.code === "Canary")
        ? t("Danger · Possible infostealer", "Tehlike · Olası bilgi hırsızı")
        : t("Danger · High risk", "Tehlike · Yüksek risk");
  if (r.verdict.level === "Suspicious") return t("Suspicious", "Şüpheli");
  if (r.live?.gaps.length || r.scan.notes.includes("invalidPE"))
    return t("Limited analysis", "Sınırlı analiz");
  return short ? t("Clean", "Temiz") : t("Low risk detected", "Düşük risk");
}
function tone(r: Result) {
  return r.verdict.level === "Safe" &&
    (r.live?.gaps.length || r.scan.notes.includes("invalidPE"))
    ? "Limited"
    : r.verdict.level;
}
function Group({
  index,
  r,
  t,
  tr,
}: {
  index: number;
  r: Report;
  t: T;
  tr: boolean;
}) {
  const groups = [
    [
      t("Canary traps", "Canary tuzakları"),
      Crosshair,
      ["Canary"],
      ["Canary", "Trap"],
    ],
    [
      t("Network & webhooks", "Ağ ve webhook’lar"),
      Network,
      ["Network", "endpoint", "drop"],
      ["Network", "DNS"],
    ],
    [
      t(
        "Files, persistence & registry",
        "Dosyalar, kalıcılık ve kayıt defteri",
      ),
      LockKeyhole,
      ["Persistence", "Exclusion", "Hosts", "startup"],
      ["Persistence", "Exclusion", "Hosts", "File"],
    ],
    [
      t("Process tree", "İşlem ağacı"),
      Workflow,
      ["inject", "spy"],
      ["Process", "Exit", "Diagnostic"],
    ],
    [
      t("Static PE & imports", "Statik PE ve içe aktarmalar"),
      Fingerprint,
      [
        "decrypt",
        "command",
        "management",
        "secrets",
        "combination",
        "reputation",
      ],
      [],
    ],
  ] as const;
  const [name, Icon, codes, kinds] = groups[index];
  const findings = r.verdict.findings.filter((f) =>
    (codes as readonly string[]).includes(f.code),
  );
  const events =
    r.live?.events.filter((e) =>
      (kinds as readonly string[]).includes(e.kind),
    ) ?? [];
  const [open, set] = useState(findings.length > 0),
    [limit, more] = useState(20);
  const pe = r.scan.pe;
  const label = (code: string) => words[code]?.[tr ? 1 : 0] ?? code;
  const extra = index === 4;
  const empty = !r.live
    ? t("Live analysis has not run.", "Canlı tarama yapılmadı.")
    : t("No recorded events in this group.", "Bu grupta kaydedilmiş olay yok.");
  return (
    <section className="glass-row rounded-[26px]">
      <Pill
        className="groupTitle"
        aria-expanded={open}
        onClick={() => set(!open)}
      >
        <Icon />
        {name}
        <span className="grow" />
        {findings.length > 0 && (
          <span className="points">
            +{findings.reduce((a, f) => a + f.points, 0)}
          </span>
        )}
        {events.length > 0 && (
          <small>
            {events.length} {t("events", "olay")}
          </small>
        )}
        <ChevronDown className={open ? "flip" : ""} />
      </Pill>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden"
          >
            <div className="groupBody">
              {findings.map((f) => (
                <div className="finding" key={f.code}>
                  {label(f.code)}
                  <div>
                    <span className="evidence">{f.evidence}</span>
                  </div>
                </div>
              ))}
              {!findings.length && !events.length && !extra && <p>{empty}</p>}
              {index === 1 && r.live?.gaps.includes("ETW") && (
                <p>
                  {t(
                    "Network and DNS tracing unavailable.",
                    "Ağ ve DNS izlemesi kullanılamıyor.",
                  )}
                </p>
              )}
              {index === 2 && events.some((e) => e.kind === "File") && (
                <p>
                  {t(
                    "Changes inside the box may include system activity.",
                    "Kabin içindeki değişiklikler sistem etkinliklerini de içerebilir.",
                  )}
                </p>
              )}
              {events.slice(0, limit).map((e, i) => (
                <div className="event" key={i}>
                  <span className="evidence">
                    {{
                      Trap: t("Decoy", "Tuzak"),
                      Canary: t("Decoy hit", "Tuzak erişimi"),
                      Process: t("Process", "İşlem"),
                      Exit: t("Exit", "Çıkış"),
                      Diagnostic: t("Error", "Hata"),
                      File: t("File", "Dosya"),
                      Network: t("Network", "Ağ"),
                      Persistence: t("Persistence", "Kalıcılık"),
                    }[e.kind] ?? e.kind}
                    {e.pid ? " · " + e.pid : ""}
                  </span>
                  <code>{e.detail}</code>
                </div>
              ))}
              {events.length > limit && (
                <Pill className="soft" onClick={() => more(limit + 50)}>
                  {t("Show more", "Daha fazla göster")}
                </Pill>
              )}
              {extra && (
                <>
                  <p>
                    {pe
                      ? pe.format +
                        " · " +
                        new Date(pe.compiled).toLocaleDateString(
                          tr ? "tr-TR" : "en-US",
                        ) +
                        " · " +
                        bytes(pe.overlay) +
                        " overlay"
                      : t(
                          "No readable PE header.",
                          "Okunabilir PE başlığı yok.",
                        )}
                  </p>
                  <code className="hash">SHA-256 · {r.scan.sha256}</code>
                  {Object.entries(r.scan.signature)
                    .filter(([k, v]) => k !== "verified" && v)
                    .map(([k, v]) => (
                      <p key={k}>
                        {k} · {v}
                      </p>
                    ))}
                  {r.scan.indicators.map((v) => (
                    <span className="evidence" key={v}>
                      {v}
                    </span>
                  ))}
                  {pe?.sections.map((s, i) => (
                    <div className="event" key={i}>
                      <code>{s.name}</code>
                      <span className="grow" />
                      {bytes(s.size)} · {t("entropy", "entropi")} {s.entropy}
                    </div>
                  ))}
                  {pe && (
                    <>
                      <p>
                        {pe.imports.length} {t("imports", "içe aktarma")}
                      </p>
                      {pe.imports.slice(0, limit).map((v, i) => (
                        <span className="evidence" key={i}>
                          {v}
                        </span>
                      ))}
                      {pe.imports.length > limit && (
                        <Pill
                          className="soft"
                          onClick={() => more(limit + 100)}
                        >
                          {t("Show more", "Daha fazla göster")}
                        </Pill>
                      )}
                    </>
                  )}
                </>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}
function App() {
  const [tr, language] = useState(
    localStorage.lang
      ? localStorage.lang === "tr"
      : navigator.language.startsWith("tr"),
  );
  const t: T = (en, tu) => (tr ? tu : en);
  const [dark, theme] = useState(localStorage.theme === "dark"),
    [accent, color] = useState<string>(localStorage.accent || accents[0]);
  const [backend, detected] = useState(""),
    [menu, registered] = useState(false),
    [maximized, max] = useState(false);
  const [page, go] = useState(0),
    [popup, open] = useState(""),
    [drag, dragging] = useState(false);
  const [r, view] = useState<Report>(),
    [recent, history] = useState<Report[]>([]),
    [latest, current] = useState(0);
  const [busy, mode] = useState(""),
    [file, target] = useState(""),
    [stage, phase] = useState(""),
    [progress, pct] = useState(0),
    [deadline, end] = useState(0),
    [now, tick] = useState(Date.now()),
    [error, fail] = useState("");
  const [seconds, duration] = useState(25),
    [interactive, toggle] = useState(false),
    [sidecars, setSidecars] = useState(localStorage.sidecars === "1"),
    [isolated, choose] = useState(false);
  const [provider, lookup] = useState(""),
    [key, api] = useState(""),
    [copied, copy] = useState(false);
  const seq = useRef(0);
  useEffect(() => {
    host?.addEventListener("message", ({ data: d }) => {
      switch (d.type) {
        case "window":
          max(d.maximized);
          break;
        case "status":
          detected(d.backend || "");
          registered(d.menu);
          if (!d.backend) choose(false);
          break;
        case "busy":
          mode(d.mode);
          phase("");
          end(0);
          pct(0);
          target(d.name);
          fail("");
          open("");
          go(0);
          if (d.mode === "static") {
            seq.current++;
            view(undefined);
          }
          break;
        case "progress":
          pct(d.n);
          break;
        case "stage":
          phase(d.stage);
          if (d.stage === "observing") {
            tick(Date.now());
            end(Date.now() + d.seconds * 1000);
          }
          break;
        case "result":
        case "partial": {
          const item = { ...d, time: Date.now(), id: seq.current };
          view(item);
          current(item.id);
          history((a) =>
            [item, ...a.filter((x) => x.id !== item.id)].slice(0, 15),
          );
          mode("");
          go(0);
          open("");
          break;
        }
        case "error":
          mode("");
          fail(d.error);
          open("");
          break;
      }
    });
    send("ready");
    const timer = setInterval(() => send("status"), 8000);
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") open("");
    };
    document.addEventListener("keydown", esc);
    return () => {
      clearInterval(timer);
      document.removeEventListener("keydown", esc);
    };
  }, []);
  useEffect(() => {
    const id = setInterval(() => tick(Date.now()), busy ? 250 : 15000);
    return () => clearInterval(id);
  }, [busy]);
  useEffect(() => {
    document.documentElement.dataset.theme = localStorage.theme = dark
      ? "dark"
      : "light";
    send("theme", { dark });
  }, [dark]);
  useEffect(() => {
    document.documentElement.lang = localStorage.lang = tr ? "tr" : "en";
  }, [tr]);
  useEffect(() => {
    localStorage.sidecars = sidecars ? "1" : "0";
  }, [sidecars]);
  useEffect(() => {
    const style = document.documentElement.style;
    style.setProperty("--accent", (localStorage.accent = accent));
    const rgb = accent
      .slice(1)
      .match(/../g)!
      .map((v: string) => parseInt(v, 16));
    ["r", "g", "b"].forEach((v, i) =>
      style.setProperty("--accent-" + v, String(rgb[i])),
    );
    style.setProperty("--accent-soft", "rgba(" + rgb + ",.12)");
    style.setProperty("--accent-ring", "rgba(" + rgb + ",.28)");
  }, [accent]);
  const changeTheme = (e: MouseEvent) => {
    const action = () => flushSync(() => theme(!dark));
    if (
      !document.startViewTransition ||
      matchMedia("(prefers-reduced-motion: reduce)").matches
    )
      return action();
    const { clientX: x, clientY: y } = e;
    document.startViewTransition(action).ready.then(() =>
      document.documentElement.animate(
        {
          clipPath: [
            "circle(0px at " + x + "px " + y + "px)",
            "circle(" +
              Math.hypot(innerWidth, innerHeight) +
              "px at " +
              x +
              "px " +
              y +
              "px)",
          ],
        },
        {
          duration: 440,
          easing: "ease-out",
          pseudoElement: "::view-transition-new(root)",
        },
      ),
    );
  };
  const opts = { seconds, interactive, sidecars, isolated: isolated && !!backend };
  const labels = [
    t("Scan", "Tarama"),
    t("History", "Geçmiş"),
    t("Chamber", "Kabin"),
  ];
  const title = backend || t("Static mode", "Statik Mod");
  const remaining = Math.max(0, Math.ceil((deadline - now) / 1000));
  const status =
    busy === "static"
      ? t("Scanning static PE", "Statik PE taranıyor") + " · " + progress + "%"
      : busy === "lookup"
        ? t("Checking hash", "Özet sorgulanıyor")
        : busy
          ? stage === "planting"
            ? t("Setting canary traps", "Canary tuzakları kuruluyor")
            : stage === "observing"
              ? remaining
                ? t("Chamber", "İzole Kabin") + " " + remaining + "s"
                : t("Collecting report", "Rapor alınıyor")
              : t("Preparing chamber", "Kabin hazırlanıyor")
          : t("Ready", "Hazır") + " · " + title;
  const pick = () => send("pick", opts);
  const togglePopup = (p: string) => open(p === popup ? "" : p);
  const navigate = (i: number) => {
    if (!busy) {
      go(i);
      if (i === 0) view(undefined);
      fail("");
      open("");
    }
  };
  const settings = (
    <>
      <div className="setting-group">
        <label>
          <Timer />
          {t("Observation time", "İzleme süresi")}
          <span className="grow" />
          <strong>{seconds}s</strong>
        </label>
        <small className="setting-hint">
          {t(
            "How long the file is monitored inside the sandbox during a live scan (5–300s). 25s catches delayed threats.",
            "Canlı taramada dosyanın izole kabinde kaç saniye izleneceğini belirler (5–300s). Gecikmeli zararlılar için 25s önerilir.",
          )}
        </small>
        <input
          aria-label={t("Seconds", "Saniye")}
          type="range"
          min="5"
          max="300"
          step="5"
          value={seconds}
          onChange={(e) => duration(+e.target.value)}
        />
      </div>
      <div className="setting-group">
        <label>
          <Box />
          {t("Interactive mode", "Etkileşimli mod")}
          <input
            type="checkbox"
            checked={interactive}
            onChange={() => toggle(!interactive)}
          />
        </label>
        <small className="setting-hint">
          {t(
            "Shows console and installer windows during live scan so you can click through prompts. Keep off for silent auto scans.",
            "Canlı taramada konsol ve kurulum pencerelerini görünür açar (sihirbazlarda ilerlemek için). Sessiz otomatik taramada kapalı kalsın.",
          )}
        </small>
      </div>
      <div className="setting-group">
        <label>
          <FolderOpen />
          {t("Include folder DLLs", "Klasördeki yan dosyaları al")}
          <input
            type="checkbox"
            checked={sidecars}
            onChange={() => setSidecars(!sidecars)}
          />
        </label>
        <small className="setting-hint">
          {t(
            "Copies companion DLLs and subfolders read-only into the sandbox (max 500 files / 512 MB). Keep off for crowded folders like Downloads.",
            "Yan DLL ve alt klasörleri kabine salt okunur kopyalar (en fazla 500 dosya / 512 MB). İndirilenler gibi kalabalık klasörlerde kapalı tutun.",
          )}
        </small>
      </div>
    </>
  );
  const recentList = recent.map((item) => {
    const ago = Math.max(0, Math.floor((now - item.time) / 60000));
    return (
      <div className="glass-row recent rounded-[26px]" key={item.id}>
        <File />
        <b className="truncate grow">{item.scan.name}</b>
        <span className={"badge " + tone(item)}>{verdict(item, t, true)}</span>
        <small>
          {ago < 1
            ? t("Just now", "Şimdi")
            : ago < 60
              ? ago + t("m ago", " dk önce")
              : Math.floor(ago / 60) + t("h ago", " sa önce")}
        </small>
        <div className="rowActions">
          <Pill
            onClick={() => {
              view(item);
              go(0);
            }}
          >
            {t("Open", "Aç")}
          </Pill>
          <Pill
            title={t("Delete", "Sil")}
            onClick={() => {
              history((a) => a.filter((x) => x !== item));
              if (r === item) view(undefined);
            }}
          >
            <Trash2 />
          </Pill>
        </div>
      </div>
    );
  });
  const canLive = backend && r && /\.(exe|msi|bat|ps1)$/i.test(r.scan.name);
  const active = r?.id === latest;
  return (
    <MotionConfig transition={spring}>
      <div
        className="app-canvas"
        onDragOver={(e) => {
          e.preventDefault();
          if (!busy && !popup) dragging(true);
        }}
        onDragLeave={(e) => {
          if (!e.relatedTarget) dragging(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          dragging(false);
          if (!busy && !popup && e.dataTransfer.files.length)
            host?.postMessageWithAdditionalObjects(
              { method: "drop", ...opts },
              [e.dataTransfer.files[0]],
            );
        }}
      >
        <header>
          <Pill className="brand" onClick={() => navigate(0)}>
            <img src="/app-icon.svg" alt="" className="brand-icon" />
            FM X-Ray
          </Pill>
          <motion.button
            layout
            className="island rounded-full pill-glass-hover"
            aria-expanded={popup === "status"}
            onClick={() => togglePopup("status")}
          >
            <motion.i layout className={busy ? "pulse" : ""} />
            <span>{status}</span>
            {busy && <small className="truncate">{file}</small>}
          </motion.button>
          <div className="controls">
            <Pill
              title={t("Minimize", "Simge durumuna küçült")}
              onClick={() => send("minimize")}
            >
              <Minus />
            </Pill>
            <Pill
              title={t("Maximize / restore", "Büyüt / geri yükle")}
              onClick={() => send("maximize")}
            >
              {maximized ? <Copy /> : <Square />}
            </Pill>
            <Pill
              title={t("Close", "Kapat")}
              className="close"
              onClick={() => send("close")}
            >
              <X />
            </Pill>
          </div>
        </header>
        <main
          className="max-w-[820px]"
          key={page + "-" + (busy || r?.id || "idle")}
        >
          {error && (
            <div className="notice">
              <ShieldAlert />
              {/Canceled/.test(error)
                ? t("Scan stopped", "Tarama durduruldu")
                : t("Operation failed", "İşlem başarısız") + " · " + error}
              <Pill onClick={() => fail("")}>
                <X />
              </Pill>
            </div>
          )}
          <motion.div
            initial={{ opacity: 0, y: 5 }}
            animate={{ opacity: 1, y: 0 }}
            className="stage"
          >
            {busy ? (
              <div className="liquid-glass chamber rounded-[32px]">
                <LoaderCircle className="spin heroIcon" />
                <h1>{status}</h1>
                <p className="truncate max-w-full">{file}</p>
                <Pill className="soft" onClick={() => send("cancel")}>
                  {t("Cancel", "İptal")}
                </Pill>
              </div>
            ) : page === 1 ? (
              <>
                <h1>{labels[1]}</h1>
                {recent.length ? (
                  recentList
                ) : (
                  <div className="empty">
                    <History />
                    {t("No scans this session", "Bu oturumda tarama yok")}
                  </div>
                )}
              </>
            ) : page === 2 ? (
              <>
                <h1>{labels[2]}</h1>
                <section className="liquid-glass cabin rounded-[32px]">
                  <h2>
                    <Box />
                    {title}
                  </h2>
                  <p>
                    {!backend
                      ? t(
                          "Enable Windows Sandbox on Pro or install Sandboxie-Plus.",
                          "Pro’da Windows Sandbox’ı etkinleştir veya Sandboxie-Plus kur.",
                        )
                      : backend === "Sandboxie-Plus"
                        ? t(
                            "Decoys use an isolated profile. Kernel tracing is unavailable and short-lived processes may be missed.",
                            "Tuzaklar yalıtılmış profilde kurulur. Çekirdek izlemesi yoktur. Kısa işlemler gözden kaçabilir.",
                          )
                        : t(
                            "Read-only sample. Network and clipboard disabled.",
                            "Örnek salt okunur. Ağ ve pano kapalı.",
                          )}
                  </p>
                  {backend ? (
                    <>
                      {settings}
                      <Pill
                        className="primary"
                        onClick={() => {
                          choose(true);
                          send("pick", { ...opts, isolated: true });
                        }}
                      >
                        <FolderOpen />
                        {t("Choose file", "Dosya seç")}
                      </Pill>
                    </>
                  ) : (
                    <Pill className="primary" onClick={() => send("install")}>
                      Sandboxie-Plus
                      <ArrowUpRight />
                    </Pill>
                  )}
                </section>
              </>
            ) : !r ? (
              <>
                <section
                  className={
                    "liquid-glass chamber rounded-[32px] " +
                    (drag ? "drag" : "")
                  }
                >
                  <div className="mark">
                    <FileUp className="heroIcon" />
                  </div>
                  <h1>
                    {t(
                      "Drop a file here or choose one",
                      "Dosyayı buraya bırak veya seç",
                    )}
                  </h1>
                  <div className="segment">
                    {[
                      t("Quick static", "Hızlı Statik"),
                      t("Isolated chamber", "İzole Kabin"),
                    ].map((label, i) => (
                      <Pill
                        key={i}
                        aria-pressed={isolated === !!i}
                        onClick={() => (i && !backend ? go(2) : choose(!!i))}
                      >
                        {isolated === !!i && (
                          <motion.span layoutId="mode" className="selected" />
                        )}
                        {i ? <Box /> : <ScanSearch />}
                        {label}
                      </Pill>
                    ))}
                  </div>
                  <Pill className="primary" onClick={pick}>
                    <FolderOpen />
                    {t("Choose file", "Dosya seç")}
                  </Pill>
                </section>
                {recent.length > 0 && (
                  <>
                    <h3>{t("Recent scans", "Son taramalar")}</h3>
                    {recentList.slice(0, 3)}
                  </>
                )}
              </>
            ) : (
              <>
                <div className="tools">
                  <Pill onClick={() => navigate(0)}>
                    <ChevronLeft />
                    {t("New scan", "Yeni tarama")}
                  </Pill>
                  <span className="grow" />
                  {active && (
                    <Pill onClick={() => send("save")}>
                      <Download />
                      JSON
                    </Pill>
                  )}
                </div>
                <section
                  className={"liquid-glass verdict rounded-[32px] " + tone(r)}
                >
                  <div className="flex items-center gap-5">
                    <div className="grow min-w-0">
                      <h2 className="truncate">{r.scan.name}</h2>
                      <p>
                        {bytes(r.scan.bytes)} ·{" "}
                        {r.live
                          ? t("Static + isolated", "Statik + kabin")
                          : t("Static", "Statik")}
                      </p>
                    </div>
                    <div className="score">
                      {r.verdict.score}
                      <small>/100</small>
                    </div>
                  </div>
                  <h1>
                    {r.verdict.level === "Safe" ? (
                      <ShieldCheck />
                    ) : (
                      <ShieldAlert />
                    )}
                    {verdict(r, t)}
                  </h1>
                  <div className="flex gap-2 flex-wrap items-center">
                    <Pill
                      className="soft"
                      title={r.scan.sha256}
                      onClick={async () => {
                        await navigator.clipboard.writeText(r.scan.sha256);
                        copy(true);
                        setTimeout(() => copy(false), 1300);
                      }}
                    >
                      {copied ? <Check /> : <Copy />}SHA-256 ·{" "}
                      {r.scan.sha256.slice(0, 8)}…
                    </Pill>
                    <span
                      className="badge signer"
                      title={r.scan.signature.subject}
                    >
                      {r.scan.signature.verified ? <BadgeCheck /> : <File />}
                      {r.scan.signature.verified
                        ? r.scan.signature.subject
                            ?.split(",")[0]
                            .replace("CN=", "") || t("Verified", "Doğrulandı")
                        : t("Unverified signature", "İmza doğrulanamadı")}
                    </span>
                    <span className="grow" />
                    {active && canLive && !r.live && (
                      <Pill
                        className="primary"
                        onClick={() => send("live", opts)}
                      >
                        <Box />
                        {t("Live scan", "Canlı tara")}
                      </Pill>
                    )}
                  </div>
                  {[...r.scan.notes, ...(r.live?.gaps ?? [])].map((n) => (
                    <p className="gap" key={n}>
                      {words[n]?.[tr ? 1 : 0] ??
                        (n.startsWith("exit ")
                          ? t("Process exit code ", "İşlem çıkış kodu ") +
                            n.slice(5)
                          : n.startsWith("registry:")
                            ? t(
                                "Registry access limited",
                                "Kayıt defteri erişimi sınırlı",
                              )
                            : n)}
                    </p>
                  ))}
                  {r.hits !== null && (
                    <p>
                      VirusTotal ·{" "}
                      {r.hits < 0
                        ? t("Unknown", "Bilinmiyor")
                        : r.hits + t(" detections", " tespit")}
                    </p>
                  )}
                  {r.bazaar !== null && (
                    <p>
                      MalwareBazaar ·{" "}
                      {r.bazaar
                        ? t("Match", "Eşleşme")
                        : t("Unknown", "Bilinmiyor")}
                    </p>
                  )}
                  {active && provider && key && (
                    <Pill
                      className="soft"
                      onClick={() =>
                        send("lookup", {
                          mb: provider === "MalwareBazaar",
                          key,
                        })
                      }
                    >
                      {provider} · {t("Check hash", "Özeti sorgula")}
                    </Pill>
                  )}
                </section>
                {[0, 1, 2, 3, 4].map((i) => (
                  <Group key={r.time + "-" + i} index={i} r={r} tr={tr} t={t} />
                ))}
              </>
            )}
          </motion.div>
        </main>
        <div className="dock-fade-scrim" />
        <nav className="dock-glass rounded-full">
          {[Scan, History, Box].map((Icon, i) => (
            <Pill
              key={i}
              aria-pressed={page === i}
              disabled={!!busy}
              onClick={() => navigate(i)}
            >
              {page === i && (
                <motion.span className="selected" layoutId="dock" />
              )}
              <Icon />
              {labels[i]}
            </Pill>
          ))}
          <i />
          <Pill title={t("Theme", "Tema")} onClick={changeTheme}>
            {dark ? <Sun /> : <Moon />}
          </Pill>
          <Pill
            title={t("Accent", "Vurgu rengi")}
            onClick={() => togglePopup("accent")}
          >
            <Palette />
          </Pill>
          <Pill
            title={t("Settings", "Ayarlar")}
            onClick={() => togglePopup("settings")}
          >
            <Settings2 />
          </Pill>
        </nav>
        <AnimatePresence>
          {popup && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className={"overlay " + popup}
              onClick={() => open("")}
            >
              <motion.section
                {...pop}
                role="dialog"
                className="liquid-glass rounded-[32px] pop"
                onClick={(e) => e.stopPropagation()}
              >
                {popup === "accent" ? (
                  <div className="flex gap-3">
                    {accents.map((c, i) => (
                      <Pill
                        style={{ background: c }}
                        aria-label={t("Accent ", "Renk ") + (i + 1)}
                        key={c}
                        onClick={() => {
                          color(c);
                          open("");
                        }}
                      >
                        {accent === c && <Check />}
                      </Pill>
                    ))}
                  </div>
                ) : popup === "status" ? (
                  <>
                    <h2>{status}</h2>
                    <p>{busy ? file : title + " · " + seconds + "s"}</p>
                    <p>
                      {backend === "Sandboxie-Plus"
                        ? t(
                            "Isolated decoy profile · Limited tracing",
                            "Yalıtılmış tuzak profili · Sınırlı izleme",
                          )
                        : backend
                          ? t("Network disabled", "Ağ kapalı")
                          : t("Static analysis only", "Yalnızca statik analiz")}
                    </p>
                  </>
                ) : (
                  <>
                    <h2>
                      {t("Settings", "Ayarlar")}
                      <span className="grow" />
                      <Pill onClick={() => open("")}>
                        <X />
                      </Pill>
                    </h2>
                    <label>
                      <Globe2 />
                      {t("Language", "Dil")}
                      <span className="grow" />
                      <Pill className="soft" onClick={() => language(!tr)}>
                        {tr ? "Türkçe" : "English"}
                      </Pill>
                    </label>
                    <div className="setting-group">
                      <label>
                        <FolderOpen />
                        X-Ray ile Tara
                        <input
                          type="checkbox"
                          checked={menu}
                          onChange={() => send("menu", { enable: !menu })}
                        />
                      </label>
                      <small className="setting-hint">
                        {t(
                          "Appears under 'Show more options' (Shift+F10) on Windows 11. Runs static scan first so a right-clicked file never executes automatically; use Live scan to run it in the sandbox.",
                          "Windows 11'de 'Diğer seçenekleri göster' (Shift+F10) altında görünür. Güvenlik için önce statik tarama yapar; dosyayı Sandboxie/Sandbox içinde çalıştırmak için Canlı tara'ya basın.",
                        )}
                      </small>
                    </div>
                    {settings}
                    <h3>{t("Hash lookup", "Özet sorgusu")}</h3>
                    <small className="setting-hint setting-hint-flush">
                      {t(
                        "Checks only the file's SHA-256 fingerprint without uploading the file. Off stays completely offline.",
                        "Dosyayı yüklemeden yalnızca SHA-256 parmak izini sorgular. Kapalıyken uygulama tamamen çevrimdışı çalışır.",
                      )}
                    </small>
                    <div className="segment">
                      {["", "VirusTotal", "MalwareBazaar"].map((v) => (
                        <Pill
                          key={v}
                          onClick={() => {
                            lookup(v);
                            api("");
                          }}
                        >
                          {provider === v && (
                            <motion.span
                              layoutId="provider"
                              className="selected"
                            />
                          )}
                          {v || t("Off", "Kapalı")}
                        </Pill>
                      ))}
                    </div>
                    {provider && (
                      <>
                        <input
                          type="password"
                          autoComplete="off"
                          value={key}
                          placeholder={t(
                            "API key · session only",
                            "API anahtarı · bu oturum",
                          )}
                          onChange={(e) => api(e.target.value)}
                        />
                        <p>
                          {t(
                            "Only the hash is sent when requested.",
                            "Sorguladığında yalnızca dosya özeti gönderilir.",
                          )}
                        </p>
                      </>
                    )}
                  </>
                )}
              </motion.section>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
