import "dotenv/config";
import cors from "cors";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import OpenAI from "openai";
import Tesseract from "tesseract.js";
import { runs, tasks } from "@trigger.dev/sdk";
import { randomUUID } from "node:crypto";
import { extractRiskObjectWithAgent } from "./src/trigger/lib/entity-extraction";
import { analyzeScamWithAgent } from "./src/trigger/lib/scam-analysis";
import { saveRiskObject } from "./src/trigger/lib/risk-storage";
import { getExactMessageCache } from "./src/trigger/lib/risk-memory";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const WORKFLOW_TIMEOUT_MS = 30_000;
const WORKFLOW_POLL_INTERVAL_MS = 750;
const LOCAL_LLM_TIMEOUT_MS = 20_000;
const AI_UNAVAILABLE_CODE = "AI_SCAN_UNAVAILABLE";

class AIScanUnavailableError extends Error {
  code = AI_UNAVAILABLE_CODE;

  constructor(message = "AI scan is not available at the moment.") {
    super(message);
    this.name = "AIScanUnavailableError";
  }
}

function hasConfiguredLLM(): boolean {
  return Boolean(
    process.env.GEMINI_API_KEY ||
      process.env.GROQ_API_KEY ||
      process.env.OPENAI_API_KEY,
  );
}

const requestedOcrProvider = process.env.OCR_PROVIDER?.toLowerCase();
const OCR_PROVIDER =
  requestedOcrProvider === "openai" && process.env.OPENAI_API_KEY
    ? "openai"
    : "tesseract";

let openaiClient: OpenAI | undefined;

function getOpenAIClient(): OpenAI {
  if (!process.env.OPENAI_API_KEY) {
    throw new Error(
      "OPENAI_API_KEY is required when OCR_PROVIDER=openai. " +
        "Add it to .env or set OCR_PROVIDER=tesseract.",
    );
  }

  openaiClient ??= new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  return openaiClient;
}

async function runLocalAnalysis(message: string, channel: string) {
  const sessionId = randomUUID().slice(0, 8);
  let riskObject;
  try {
    riskObject = await Promise.race([
      (async () => {
        const cachedRiskObject = await getExactMessageCache({
          sessionId,
          message,
          channel,
        });
        if (cachedRiskObject) return cachedRiskObject;

        const extractedRiskObject = await extractRiskObjectWithAgent({
          sessionId,
          message,
          channel,
        });
        return analyzeScamWithAgent(extractedRiskObject);
      })(),
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error("Local agent analysis timed out")),
          LOCAL_LLM_TIMEOUT_MS,
        ),
      ),
    ]);
  } catch (error) {
    console.error("AI scan provider unavailable.", error);
    throw new AIScanUnavailableError();
  }

  await saveRiskObject(riskObject);

  return {
    sessionId,
    analyzedMessage: message,
    isScam: riskObject.scam_analysis.is_scam,
    riskLevel: riskObject.scam_analysis.risk_level,
    scamType: riskObject.scam_analysis.scam_type,
    riskScore: riskObject.scam_analysis.risk_score,
    warning: riskObject.scam_analysis.explanation,
    matchedPatterns: riskObject.scam_analysis.matched_patterns,
  };
}

async function extractScreenshotText(screenshot: string): Promise<string> {
  if (OCR_PROVIDER === "openai") {
    const response = await getOpenAIClient().chat.completions.create({
      model: "gpt-4o-mini",
      messages: [
        {
          role: "user",
          content: [
            {
              type: "image_url",
              image_url: { url: screenshot },
            },
            {
              type: "text",
              text: "Extract all text from this image. Return only the text content and preserve the wording.",
            },
          ],
        },
      ],
      max_tokens: 500,
    });

    return response.choices[0].message.content?.trim() || "";
  }

  const base64Data = screenshot.replace(/^data:image\/\w+;base64,/, "");
  const buffer = Buffer.from(base64Data, "base64");
  const {
    data: { text },
  } = await Tesseract.recognize(buffer, "eng");
  return text.trim();
}

app.use(cors());
app.use(express.json({ limit: "10mb" }));

app.get("/api/health", (_req, res) => {
  const aiAvailable = hasConfiguredLLM();
  res.json({
    status: aiAvailable ? "ok" : "degraded",
    message: aiAvailable
      ? "AI Scam Shield API is running"
      : "AI scan is not available at the moment.",
    aiAvailable,
    llmProvider: process.env.LLM_PROVIDER || "gemini",
    ocrProvider: OCR_PROVIDER,
  });
});

app.post("/api/analyze", async (req, res) => {
  try {
    const { message, screenshot, channel = "SMS" } = req.body;
    let messageText = typeof message === "string" ? message.trim() : "";

    if (screenshot) {
      try {
        messageText = await extractScreenshotText(screenshot);
      } catch (error) {
        return res.status(400).json({
          error: "Failed to extract text from screenshot",
          message: error instanceof Error ? error.message : "Unknown OCR error",
        });
      }
    }

    if (!messageText) {
      return res.status(400).json({
        error: "No message provided",
        message: "Provide either message text or a screenshot.",
      });
    }

    if (process.env.TRIGGER_SECRET_KEY) {
      try {
        const handle = await tasks.trigger("analyze-suspicious-message", {
          message: messageText,
          channel,
        });

        const deadline = Date.now() + WORKFLOW_TIMEOUT_MS;
        let run = await runs.retrieve(handle.id);

        while (!run.isCompleted && Date.now() < deadline) {
          await new Promise((resolve) =>
            setTimeout(resolve, WORKFLOW_POLL_INTERVAL_MS),
          );
          run = await runs.retrieve(handle.id);
        }

        if (!run.isCompleted) {
          throw new Error(`Trigger.dev workflow timed out: ${handle.id}`);
        }
        if (!run.isSuccess || !run.output) {
          throw new Error(run.error?.message || "Trigger.dev returned no result.");
        }

        return res.json({
          ...(run.output as Record<string, unknown>),
          analyzedMessage: messageText,
        });
      } catch (error) {
        console.warn(
          "Trigger.dev unavailable or slow; using local fallback.",
          error,
        );
      }
    }

    try {
      return res.json(await runLocalAnalysis(messageText, channel));
    } catch (fallbackError) {
      if (fallbackError instanceof AIScanUnavailableError) {
        return res.status(503).json({
          error: "AI scan unavailable",
          code: fallbackError.code,
          message: fallbackError.message,
        });
      }
      throw fallbackError;
    }
  } catch (error) {
    console.error("Analysis failed:", error);
    return res.status(500).json({
      error: "Analysis failed",
      message: error instanceof Error ? error.message : "Unknown error",
    });
  }
});

// Serve the built React frontend (web-ui/dist) in production
const webDistDir = path.resolve(process.cwd(), "web-ui", "dist");
const webIndexHtml = path.join(webDistDir, "index.html");

if (fs.existsSync(webIndexHtml)) {
  app.use(express.static(webDistDir));
  app.use((req, res, next) => {
    if (req.method !== "GET" || req.path.startsWith("/api/")) {
      return next();
    }
    return res.sendFile(webIndexHtml);
  });
}

const server = app.listen(PORT, "0.0.0.0", () => {
  if (requestedOcrProvider === "openai" && !process.env.OPENAI_API_KEY) {
    console.warn(
      "OCR_PROVIDER=openai but OPENAI_API_KEY is missing; using Tesseract.",
    );
  }

  console.log(`AI Scam Shield API running on port ${PORT}`);
  console.log(`LLM provider: ${process.env.LLM_PROVIDER || "gemini"}`);
  console.log(`OCR provider: ${OCR_PROVIDER}`);
});

server.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Port ${PORT} is already in use. Stop the older API process.`);
    process.exit(1);
  }
  throw error;
});

export default app;
