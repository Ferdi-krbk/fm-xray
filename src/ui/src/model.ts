type Entry = { kind: string; pid: number; detail: string };
type Result = {
  scan: {
    name: string;
    bytes: number;
    sha256: string;
    notes: string[];
    signature: {
      verified: boolean;
      subject?: string;
      issuer?: string;
      from?: string;
      until?: string;
      timestamp?: string;
      status?: string;
    };
    indicators: string[];
    pe?: {
      format: string;
      imports: string[];
      sections: { name: string; size: number; entropy: number }[];
      compiled: string;
      overlay: number;
    };
  };
  live?: { events: Entry[]; gaps: string[] };
  bazaar: boolean | null;
  hits: number | null;
  verdict: {
    level: string;
    score: number;
    findings: { code: string; points: number; evidence: string }[];
  };
};
type Message = {
  type: string;
  mode: string;
  name: string;
  stage: string;
  seconds: number;
  maximized: boolean;
  n: number;
  backend: string;
  menu: boolean;
  error: string;
} & Result;
type Bridge = {
  postMessage: (m: object) => void;
  postMessageWithAdditionalObjects: (m: object, f: File[]) => void;
  addEventListener: (k: string, f: (e: { data: Message }) => void) => void;
};
const host = (window as unknown as { chrome?: { webview?: Bridge } }).chrome
  ?.webview;
const send = (method: string, data = {}) =>
  host?.postMessage({ method, ...data });
const words: Record<string, [string, string]> = {
  endpoint: [
    "Contains a webhook or messaging endpoint",
    "Webhook veya mesajlaşma adresi içeriyor",
  ],
  drop: [
    "References a file service or IP address",
    "Dosya servisine veya IP adresine başvuruyor",
  ],
  secrets: [
    "Mentions browser or wallet data",
    "Tarayıcı veya cüzdan verilerine ait ifadeler içeriyor",
  ],
  command: [
    "Contains a sensitive shell command",
    "Hassas bir sistem komutu içeriyor",
  ],
  management: [
    "References Windows management tools",
    "Windows yönetim aracı içeriyor",
  ],
  decrypt: [
    "Imports credential or decryption functions",
    "Kimlik bilgisi veya şifre çözme işlevi içeriyor",
  ],
  inject: [
    "Imports functions used for process injection",
    "Başka bir işleme kod eklemeye yarayan işlevler içeriyor",
  ],
  spy: [
    "Includes keyboard or screen capture functions",
    "Klavye veya ekran yakalama işlevleri içeriyor",
  ],
  startup: [
    "Can edit the registry or install services",
    "Kayıt defterini değiştirebilir veya hizmet kurabilir",
  ],
  combination: [
    "Data targets and outbound endpoints occur together",
    "Hassas veri adları ve dış bağlantı adresleri bir arada",
  ],
  reputation: [
    "Hash flagged by VirusTotal (3+ engines) or MalwareBazaar",
    "VirusTotal (3+ motor) veya MalwareBazaar bu özeti işaretledi",
  ],
  Canary: [
    "A decoy was accessed or changed during the scan",
    "Tarama sırasında bir tuzak dosyasına erişildi veya dosya değiştirildi",
  ],
  Persistence: [
    "A startup or service entry changed",
    "Başlangıç veya hizmet kaydı değişti",
  ],
  Exclusion: ["Defender exclusions changed", "Defender dışlamaları değişti"],
  Hosts: ["The hosts file changed", "Hosts dosyası değişti"],
  Network: ["Outbound activity observed", "Dış bağlantı etkinliği gözlendi"],
  packed: [
    "Packing or high entropy alone adds no points",
    "Paketleme veya yüksek entropi tek başına puan eklemez",
  ],
  sampled: [
    "Large file · string search sampled, full hash computed",
    "Büyük dosya · dizeler örneklendi, tam özet hesaplandı",
  ],
  invalidPE: [
    "PE structure unreadable · limited analysis",
    "PE yapısı okunamadı · sınırlı analiz",
  ],
  timestampOnly: [
    "Some decoys rely on file metadata. Brief reads may be missed.",
    "Bazı tuzaklar dosya bilgileriyle izleniyor. Kısa okumalar kaçabilir.",
  ],
  ETW: [
    "Kernel tracing unavailable. Child process sampling may miss brief activity.",
    "Çekirdek izlemesi yok. Örnekleme kısa işlemleri kaçırabilir.",
  ],
  limit: ["Event limit reached", "Olay sınırına ulaşıldı"],
};
export { host, send, words };
export type { Entry, Result, Message };
