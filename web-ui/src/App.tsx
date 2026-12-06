import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import PhonePreview, { getDisplayRiskLevel } from "./PhonePreview";
import type {
  AnalysisResult,
  BackendRiskLevel,
  ConversationMessage,
} from "./types";
import "./frontend-demo.css";

type ToastKind = "error" | "success";

interface ToastState {
  id: number;
  kind: ToastKind;
  title: string;
  message: string;
}

const API_URL = `${import.meta.env.VITE_API_URL || ""}/api/analyze`;
const REQUEST_TIMEOUT_MS = 45_000;
const AI_UNAVAILABLE_CODE = "AI_SCAN_UNAVAILABLE";

class AIScanUnavailableError extends Error {
  constructor() {
    super("AI scan is not available at the moment.");
    this.name = "AIScanUnavailableError";
  }
}

const EXAMPLES = [
  {
    label: "Delivery scam",
    tone: "danger",
    text: "USPS Alert: Your package could not be delivered. Click www[.]usps-support-update[.]com to update your information.",
  },
  {
    label: "Fake bank",
    tone: "warning",
    text: "URGENT: TD Bank Security Team says your account is compromised. Transfer $2,500 immediately and do not tell anyone.",
  },
  {
    label: "Benign message",
    tone: "safe",
    text: "Hi Mom, can you send me $50 for groceries? My account is low this week. Thanks!",
  },
] as const;

const PATTERN_LABELS: Record<string, string> = {
  urgency: "Urgency or pressure",
  impersonation: "Impersonation",
  payment_coercion: "Requests for payment",
  verification_code: "Requests for verification codes",
  suspicious_link: "Suspicious links",
  information_harvesting: "Requests for personal information",
  high_amount: "Large payment request",
  secrecy_demand: "Secrecy or isolation",
  suspicious_domain: "Suspicious sender or domain",
  too_good_to_be_true: "Too-good-to-be-true offer",
};

function Icon({ name, size = 20 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    shield: (
      <>
        <path d="M12 3 5 6v5c0 4.6 2.8 8.7 7 10 4.2-1.3 7-5.4 7-10V6l-7-3Z" />
        <path d="m9.4 12 1.7 1.7 3.8-4" />
      </>
    ),
    message: (
      <>
        <path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4v8Z" />
        <path d="M8 9h8M8 13h5" />
      </>
    ),
    search: (
      <>
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-4-4" />
      </>
    ),
    lock: (
      <>
        <rect x="5" y="10" width="14" height="11" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      </>
    ),
    alert: (
      <>
        <path d="M12 3 2.7 20h18.6L12 3Z" />
        <path d="M12 9v4m0 3h.01" />
      </>
    ),
    copy: (
      <>
        <rect x="8" y="8" width="11" height="12" rx="2" />
        <path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h3" />
      </>
    ),
    arrow: <path d="M5 12h14m-5-5 5 5-5 5" />,
  };

  return (
    <svg
      aria-hidden="true"
      className="icon"
      fill="none"
      height={size}
      viewBox="0 0 24 24"
      width={size}
    >
      <g
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="1.8"
      >
        {paths[name] ?? paths.shield}
      </g>
    </svg>
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function getString(root: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    if (typeof root[key] === "string" && root[key]) return root[key] as string;
  }
  return "";
}

function getStringArray(root: Record<string, unknown>, keys: string[]): string[] {
  for (const key of keys) {
    if (Array.isArray(root[key])) {
      return (root[key] as unknown[]).filter(
        (item): item is string => typeof item === "string",
      );
    }
  }
  return [];
}

function normalizeAnalysisResult(
  data: unknown,
  submittedMessage: string,
): AnalysisResult {
  const root = isRecord(data) && isRecord(data.output) ? data.output : data;
  if (!isRecord(root)) {
    throw new Error("The analysis service returned an unreadable response.");
  }

  const scoreValue =
    typeof root.riskScore === "number"
      ? root.riskScore
      : typeof root.score === "number"
        ? root.score
        : 0;
  const riskScore = Math.round(Math.min(100, Math.max(0, scoreValue)));
  const returnedLevel = getString(root, ["riskLevel", "risk_level"]);
  const normalizedLevel = `${returnedLevel.charAt(0).toUpperCase()}${returnedLevel
    .slice(1)
    .toLowerCase()}` as BackendRiskLevel;
  const riskLevel: BackendRiskLevel = [
    "Low",
    "Medium",
    "High",
    "Critical",
  ].includes(normalizedLevel)
    ? normalizedLevel
    : riskScore <= 30
      ? "Low"
      : riskScore <= 65
        ? "Medium"
        : "High";

  const rawPatterns = getStringArray(root, [
    "detectedPatterns",
    "warningSigns",
    "matchedPatterns",
    "patterns",
  ]);
  const warningSigns = rawPatterns.map(
    (pattern) =>
      PATTERN_LABELS[pattern.toLowerCase()] ||
      pattern.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase()),
  );
  const explanation =
    getString(root, ["explanation", "warning", "message"]) ||
    "The scan completed, but no detailed explanation was returned.";
  const displayLevel = getDisplayRiskLevel(riskScore);
  const defaultRecommendation =
    displayLevel === "High"
      ? "Do not respond or share information. Block the sender and report the message."
      : displayLevel === "Medium"
        ? "Pause and verify the request independently before responding."
        : "Continue cautiously and verify unexpected requests through official channels.";

  return {
    sessionId:
      getString(root, ["sessionId", "session_id"]) || crypto.randomUUID().slice(0, 8),
    analyzedMessage:
      getString(root, ["analyzedMessage", "messageText", "sourceText"]) ||
      submittedMessage,
    riskLevel,
    riskScore,
    scamType: getString(root, ["scamType", "scam_type"]) || "Unclassified message",
    explanation,
    warningSigns,
    recommendation:
      getString(root, ["recommendation", "recommendedAction", "action"]) ||
      defaultRecommendation,
  };
}

function getSenderLabel(result: AnalysisResult): string {
  const context =
    `${result.scamType} ${result.analyzedMessage} ${result.warningSigns.join(" ")}`.toLowerCase();
  if (/usps|postal|package|delivery|courier/.test(context)) return "Delivery Support";
  if (/bank|account|transfer|payment/.test(context)) return "Bank Security Team";
  if (/job|hiring|employer|equipment/.test(context)) return "Hiring Manager";
  if (/cra|government|tax/.test(context)) return "Government Services";
  return "Unknown Sender";
}

function getRequestError(error: unknown): string {
  if (error instanceof DOMException && error.name === "AbortError") {
    return "The analysis took too long and was stopped. Check the local services and retry.";
  }
  if (error instanceof TypeError) {
    return "Could not reach localhost:3000. Start the app with “npm run start”.";
  }
  return error instanceof Error
    ? error.message
    : "Something unexpected interrupted the analysis.";
}

export default function FraudDetectorDemo() {
  const [messageText, setMessageText] = useState("");
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState("");
  const [aiUnavailable, setAiUnavailable] = useState(false);
  const [messages, setMessages] = useState<ConversationMessage[]>([]);
  const [latestResult, setLatestResult] = useState<AnalysisResult | null>(null);
  const [toast, setToast] = useState<ToastState | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);
  const requestSequenceRef = useRef(0);
  const toastSequenceRef = useRef(0);
  const hasContent = messageText.trim().length > 0;

  const showToast = (kind: ToastKind, title: string, message: string) => {
    toastSequenceRef.current += 1;
    setToast({ id: toastSequenceRef.current, kind, title, message });
  };

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (!loading) return;
    setProgress(8);
    const timer = window.setInterval(() => {
      setProgress((current) => Math.min(92, current + (current < 55 ? 7 : 2)));
    }, 650);
    return () => window.clearInterval(timer);
  }, [loading]);

  useEffect(
    () => () => {
      abortControllerRef.current?.abort();
    },
    [],
  );

  const useExample = (text: string) => {
    setMessageText(text);
    setError("");
  };

  const analyzeMessage = async () => {
    const submittedMessage = messageText.trim();
    if (!submittedMessage || loading) {
      if (!submittedMessage) {
        const message = "Paste a suspicious text message before starting the scan.";
        setError(message);
        showToast("error", "Message needed", message);
      }
      return;
    }

    requestSequenceRef.current += 1;
    const requestId = requestSequenceRef.current;
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    setLoading(true);
    setProgress(0);
    setError("");
    setAiUnavailable(false);
    setLatestResult(null);

    try {
      const response = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: submittedMessage,
          screenshot: null,
          channel: "SMS",
        }),
        signal: controller.signal,
      });
      const body = (await response.json().catch(() => null)) as unknown;

      if (!response.ok) {
        const apiError = isRecord(body) ? body : {};
        if (apiError.code === AI_UNAVAILABLE_CODE || response.status === 503) {
          throw new AIScanUnavailableError();
        }
        throw new Error(
          getString(apiError, ["message", "error"]) ||
            `Analysis failed with status ${response.status}.`,
        );
      }

      const result = normalizeAnalysisResult(body, submittedMessage);
      if (requestId !== requestSequenceRef.current) return;

      setProgress(100);
      await new Promise((resolve) => window.setTimeout(resolve, 180));
      const now = new Intl.DateTimeFormat([], {
        hour: "numeric",
        minute: "2-digit",
      }).format(new Date());
      setMessages((current) => [
        ...current,
        {
          id: `${result.sessionId}-${Date.now()}`,
          text: result.analyzedMessage,
          sender: getSenderLabel(result),
          timestamp: now,
          result,
        },
      ]);
      setAiUnavailable(false);
      setLatestResult(result);
      showToast(
        "success",
        "Scan complete",
        `${getDisplayRiskLevel(result.riskScore)} risk · ${result.riskScore}/100`,
      );
    } catch (requestError) {
      if (requestId !== requestSequenceRef.current) return;
      if (requestError instanceof AIScanUnavailableError) {
        setAiUnavailable(true);
        setLatestResult(null);
        setError("");
        return;
      }
      const message = getRequestError(requestError);
      setError(message);
      showToast("error", "Analysis unavailable", message);
    } finally {
      window.clearTimeout(timeoutId);
      if (requestId === requestSequenceRef.current) {
        setLoading(false);
        setProgress(0);
      }
    }
  };

  const reportResult = async (result: AnalysisResult) => {
    const report = [
      "AI SCAM SHIELD REPORT",
      `Risk: ${getDisplayRiskLevel(result.riskScore)} (${result.riskScore}/100)`,
      `Type: ${result.scamType}`,
      `Warning signs: ${result.warningSigns.join(", ") || "None returned"}`,
      `Explanation: ${result.explanation}`,
      `Recommendation: ${result.recommendation}`,
      `Session: ${result.sessionId}`,
    ].join("\n");

    try {
      await navigator.clipboard.writeText(report);
      showToast("success", "Report copied", "The case details are ready to share.");
    } catch {
      showToast("error", "Copy blocked", "Clipboard access was unavailable.");
    }
  };

  const clearConversation = () => {
    setMessages([]);
    setLatestResult(null);
  };

  const displayLevel = latestResult
    ? getDisplayRiskLevel(latestResult.riskScore)
    : null;

  return (
    <main className="scam-shield">
      <div aria-hidden="true" className="ambient ambient-one" />
      <div aria-hidden="true" className="ambient ambient-two" />

      <header className="site-header">
        <a className="brand" href="#analysis-workspace" aria-label="AI Scam Shield home">
          <span className="brand-mark">
            <Icon name="shield" size={24} />
          </span>
          <span>
            <strong>AI Scam Shield</strong>
            <small>Text message fraud detection</small>
          </span>
        </a>
        <div className="privacy-pill">
          <Icon name="lock" size={16} />
          Local secure preview
        </div>
      </header>

      <section className="hero" aria-labelledby="page-title">
        <div className="eyebrow">
          <span className="eyebrow-dot" />
          AI-powered scam screening
        </div>
        <h1 id="page-title">
          Pause before you <span>pay.</span>
        </h1>
        <p>
          Scan a suspicious text message, review the detailed analysis, and see
          the risk warning arrive on the simulated phone.
        </p>
      </section>

      <section className="workspace-grid" id="analysis-workspace">
        <div className="analysis-card">
          <div className="card-heading">
            <div>
              <span className="step-label">Scan a suspicious text</span>
              <h2>What message would you like to check?</h2>
              <p>Paste the exact text below. The phone updates after analysis.</p>
            </div>
            <span className="live-badge">
              <span />
              {loading ? "Scanning" : "Ready"}
            </span>
          </div>

          <div className="single-input-label">
            <span className="single-input-icon">
              <Icon name="message" size={20} />
            </span>
            <div>
              <strong>Text message</strong>
              <small>Paste a suspicious SMS for analysis</small>
            </div>
          </div>

          <div className="text-input-wrap">
            <div className="input-label-row">
              <label htmlFor="scam-message-input">Message content</label>
              <span>{messageText.length.toLocaleString()} characters</span>
            </div>
            <textarea
              disabled={loading}
              id="scam-message-input"
              maxLength={10_000}
              onChange={(event) => {
                setMessageText(event.target.value);
                setError("");
              }}
              placeholder="Paste the suspicious text message…"
              rows={8}
              value={messageText}
            />
            <p className="input-note">
              <Icon name="lock" size={14} />
              Remove passwords, card numbers, and other sensitive information.
            </p>
          </div>

          <div className="examples-block">
            <div className="examples-heading">
              <span>Load a realistic example</span>
              <small>Sample messages</small>
            </div>
            <div className="example-buttons">
              {EXAMPLES.map((example) => (
                <button
                  className={`example-button ${example.tone}`}
                  disabled={loading}
                  key={example.label}
                  onClick={() => useExample(example.text)}
                  type="button"
                >
                  <span />
                  {example.label}
                </button>
              ))}
            </div>
          </div>

          {aiUnavailable && (
            <div className="ai-unavailable-panel" role="status">
              <span className="ai-unavailable-icon">
                <Icon name="alert" size={20} />
              </span>
              <div>
                <strong>AI scan is not available at the moment</strong>
                <p>
                  Risk scoring and phone notifications are paused until an AI
                  provider is available again.
                </p>
              </div>
            </div>
          )}

          {error && !aiUnavailable && (
            <div className="inline-error" role="alert">
              <span className="error-icon">
                <Icon name="alert" size={18} />
              </span>
              <div>
                <strong>We couldn’t run that check</strong>
                <p>{error}</p>
              </div>
              <button
                className="retry-button"
                disabled={!hasContent || loading}
                onClick={analyzeMessage}
                type="button"
              >
                Retry
              </button>
            </div>
          )}

          {loading && (
            <div className="analysis-progress" aria-live="polite">
              <div className="progress-copy">
                <span className="analysis-spinner" />
                <span>
                  <strong>Analyzing message…</strong>
                  <small>Checking links, pressure tactics, and impersonation</small>
                </span>
                <b>{progress}%</b>
              </div>
              <div
                aria-label={`Analysis ${progress}% complete`}
                aria-valuemax={100}
                aria-valuemin={0}
                aria-valuenow={progress}
                className="progress-track"
                role="progressbar"
              >
                <span style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}

          <button
            className="analyze-button"
            disabled={!hasContent || loading}
            onClick={analyzeMessage}
            type="button"
          >
            {loading ? (
              <>
                Analyzing message…
                <span className="button-pulse" />
              </>
            ) : (
              <>
                <Icon name="search" size={20} />
                Analyze for scam signals
                <Icon name="arrow" size={18} />
              </>
            )}
          </button>

          {latestResult && displayLevel && (
            <section
              className={`external-result-card risk-${displayLevel.toLowerCase()}`}
              aria-labelledby="analysis-result-title"
            >
              <div className="external-result-heading">
                <span className="external-result-icon">
                  {displayLevel === "Low" ? "✓" : "!"}
                </span>
                <div>
                  <span>Analysis complete</span>
                  <h3 id="analysis-result-title">{latestResult.scamType}</h3>
                </div>
                <div className="external-risk-score">
                  <strong>{latestResult.riskScore}</strong>
                  <span>/100</span>
                  <small>{displayLevel} risk</small>
                </div>
              </div>

              <p className="external-explanation">{latestResult.explanation}</p>

              <div className="external-result-grid">
                <div>
                  <strong>Warning signs</strong>
                  <ul>
                    {(latestResult.warningSigns.length
                      ? latestResult.warningSigns
                      : ["No major warning patterns returned"]
                    ).map((sign) => (
                      <li key={sign}>{sign}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <strong>Recommended action</strong>
                  <p>{latestResult.recommendation}</p>
                </div>
              </div>

              <div className="external-result-footer">
                <span>Case {latestResult.sessionId}</span>
                <button onClick={() => reportResult(latestResult)} type="button">
                  <Icon name="copy" size={15} />
                  Copy report
                </button>
              </div>
            </section>
          )}
        </div>

        <PhonePreview
          messages={messages}
          notification={latestResult}
          onClear={clearConversation}
        />
      </section>

      <footer>
        <span>
          <Icon name="shield" size={15} />
          AI Scam Shield
        </span>
        <p>When in doubt, stop and contact the organization directly.</p>
      </footer>

      {toast && (
        <div
          aria-live={toast.kind === "error" ? "assertive" : "polite"}
          className={`toast toast-${toast.kind}`}
          key={toast.id}
          role={toast.kind === "error" ? "alert" : "status"}
        >
          <span>{toast.kind === "error" ? "!" : "✓"}</span>
          <div>
            <strong>{toast.title}</strong>
            <p>{toast.message}</p>
          </div>
          <button onClick={() => setToast(null)} type="button" aria-label="Dismiss">
            ×
          </button>
        </div>
      )}
    </main>
  );
}
