/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express, { Request, Response } from "express";
import path from "path";
import dotenv from "dotenv";
import { GoogleGenAI, Type } from "@google/genai";
import { createServer as createViteServer } from "vite";
import { ScanStatus, ScanResult, HeuristicDetail } from "./src/types";

// Load environment variables
dotenv.config();

const app = express();
const PORT = 3000;

// Body parser
app.use(express.json());

// Initialize Gemini Client safely
let ai: GoogleGenAI | null = null;
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;

if (GEMINI_API_KEY && GEMINI_API_KEY !== "MY_GEMINI_API_KEY") {
  try {
    ai = new GoogleGenAI({
      apiKey: GEMINI_API_KEY,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
    console.log("Gemini API client initialized successfully.");
  } catch (error) {
    console.error("Failed to initialize Gemini API Client:", error);
  }
} else {
  console.log("Gemini API key is not configured. Running in pure Heuristic Mode.");
}

// Famous Brands & Official Domain list for impersonation detection
const OFFICIAL_BRANDS = [
  { name: "PayPal", keyword: "paypal", officialDomains: ["paypal.com", "paypal.me", "paypal-corp.com"] },
  { name: "Google", keyword: "google", officialDomains: ["google.com", "gmail.com", "youtube.com", "blogspot.com"] },
  { name: "Microsoft", keyword: "microsoft", officialDomains: ["microsoft.com", "office.com", "outlook.com", "live.com", "azure.com", "sharepoint.com"] },
  { name: "Apple", keyword: "apple", officialDomains: ["apple.com", "icloud.com", "me.com"] },
  { name: "Amazon", keyword: "amazon", officialDomains: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com"] },
  { name: "Netflix", keyword: "netflix", officialDomains: ["netflix.com", "netflix360.com"] },
  { name: "Facebook", keyword: "facebook", officialDomains: ["facebook.com", "fb.com", "messenger.com"] },
  { name: "Instagram", keyword: "instagram", officialDomains: ["instagram.com", "instagr.am"] },
  { name: "Steam", keyword: "steam", officialDomains: ["steampowered.com", "steamcommunity.com", "steamstatic.com"] },
  { name: "Bank of America", keyword: "bankofamerica", officialDomains: ["bankofamerica.com", "bofa.com"] },
  { name: "Chase", keyword: "chase", officialDomains: ["chase.com", "jpmorganchase.com"] },
  { name: "Wells Fargo", keyword: "wellsfargo", officialDomains: ["wellsfargo.com"] },
];

// List of popular URL shorteners
const SHORT_DOMAINS = [
  "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly", "rebrand.ly", "tiny.cc", "shorte.st", "cutt.ly"
];

// Suspicious keywords checklist
const SUSPICIOUS_WORDS = [
  "login", "verify", "bank", "update", "password", "secure", "signin", "account",
  "support", "billing", "confirm", "security", "wallet", "netbanking", "claims",
  "refund", "giftcard", "free", "recovery", "auth"
];

// Helper to normalize the user's input URL so Node's URL can parse it
function normalizeUrl(input: string): string {
  let cleaned = input.trim();
  if (!cleaned) return "";
  if (!/^https?:\/\//i.test(cleaned)) {
    // We default to http:// just for parsing hostnames. 
    // The missing HTTPS flag will correctly identify if starting string originally lacked https://
    cleaned = "http://" + cleaned;
  }
  return cleaned;
}

// Shannon Entropy helper to find randomized domains (DGA strings)
function calculateEntropy(str: string): number {
  const len = str.length;
  if (len === 0) return 0;
  const counts: Record<string, number> = {};
  for (let i = 0; i < len; i++) {
    const c = str[i];
    counts[c] = (counts[c] || 0) + 1;
  }
  let entropy = 0;
  for (const char in counts) {
    const p = counts[char] / len;
    entropy -= p * Math.log2(p);
  }
  return parseFloat(entropy.toFixed(2));
}

// Local heuristic calculation function
function scanHeuristics(rawUrl: string): ScanResult {
  const normalized = normalizeUrl(rawUrl).trim();
  
  let score = 0;
  const reasons: string[] = [];
  const advice: string[] = [];
  
  let hasHttps = rawUrl.trim().toLowerCase().startsWith("https://");
  let isIpAddress = false;
  let isShortener = false;
  let subdomainCount = 0;
  let hyphenCount = 0;
  let brandImpersonationDetected = false;
  let targetBrand = "None";
  let domainEntropy = 0;
  
  const matchedKeywords: string[] = [];
  
  let hostname = "";
  let pathname = "";
  
  try {
    const urlObj = new URL(normalized);
    hostname = urlObj.hostname.toLowerCase();
    pathname = urlObj.pathname.toLowerCase() + urlObj.search.toLowerCase();
    
    // 1. IP Address Check
    const ipReg = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/;
    if (ipReg.test(hostname)) {
      isIpAddress = true;
      score += 45;
      reasons.push("IP Address instead of Domain: The URL uses a numeric IP address directly. Legitimate companies almost exclusively use registered domain names.");
    }
    
    // 2. Shortened Domain Check
    if (SHORT_DOMAINS.includes(hostname)) {
      isShortener = true;
      score += 25;
      reasons.push("URL Shortener Detected: This link uses a shortening service which conceals the real landing page. Phishers often hide threats using redirections.");
    }
    
    // 3. Subdomains Count Check
    // e.g. "signin.banking.wellsfargo.com.attacker.com" -> splits to 6 elements
    const parts = hostname.split(".");
    if (parts.length > 3 && !isIpAddress) {
      subdomainCount = parts.length - 2; // Subtract main domain + TLD
      if (subdomainCount >= 3) {
        score += 20;
        reasons.push(`Excessive Subdomains (${subdomainCount}): Phishing sites use nested subdomains to make the URL look legitimate (e.g. including target brands in subdomains).`);
      }
    }
    
    // 4. Hyphens count in host
    const hyphens = (hostname.match(/-/g) || []).length;
    hyphenCount = hyphens;
    if (hyphens >= 2) {
      const increment = hyphens >= 4 ? 30 : 15;
      score += increment;
      reasons.push(`Excessive Hyphens (${hyphens}) in Domain: Phishing domains string words together with multiple hyphens (e.g., 'paypal-security-signin.com') to confuse users.`);
    }
    
    // 5. Suspicious Words check
    const fullTextToCheck = hostname + pathname;
    SUSPICIOUS_WORDS.forEach(word => {
      const regex = new RegExp(`\\b${word}\\b|[-_]${word}[-_]`, "i");
      if (regex.test(fullTextToCheck)) {
        matchedKeywords.push(word);
      }
    });
    
    if (matchedKeywords.length > 0) {
      const inc = Math.min(matchedKeywords.length * 15, 35);
      score += inc;
      reasons.push(`Suspicious Keywords Found: Contains words associated with phishing/authentication (${matchedKeywords.join(", ")}).`);
    }
    
    // 6. Brand Impersonation / Mimicry Heuristics
    if (!isIpAddress) {
      for (const brand of OFFICIAL_BRANDS) {
        if (hostname.includes(brand.keyword)) {
          // Check if it ends with one of the genuine, official domains
          const isOfficial = brand.officialDomains.some(dom => 
            hostname === dom || hostname.endsWith("." + dom)
          );
          if (!isOfficial) {
            brandImpersonationDetected = true;
            targetBrand = brand.name;
            score += 50;
            reasons.push(`Brand Impersonation Detected: The domain references '${brand.name}' but does NOT belong to its official registered domains. This is a very common phishing tactic.`);
          }
        }
      }
    }
    
    // 7. Domain Entropy Check
    // Get main registration domain (SLD) if possible, else use whole host
    const sld = parts.length >= 2 ? parts[parts.length - 2] : hostname;
    domainEntropy = calculateEntropy(sld);
    if (domainEntropy > 3.8 && sld.length > 10) {
      score += 15;
      reasons.push(`High Character Randomness (Entropy: ${domainEntropy}): The main domain contains highly randomized strings, representative of automated domain generation algorithms (DGA) used by attackers.`);
    }
    
  } catch (error) {
    score += 30;
    reasons.push("Malformed URL Structure: The input is not a standard web URL and was difficult to safely parse. Use extreme caution.");
  }
  
  // 8. Missing HTTPS Flag
  if (!hasHttps) {
    score += 20;
    reasons.push("Missing HTTPS (Unencrypted): The URL begins with unsecure HTTP. Sensitive information sent over this site can be easily intercepted.");
  }
  
  // Cap score
  const finalScore = Math.min(score, 100);
  
  // Determine Status
  let status = ScanStatus.SAFE;
  if (finalScore >= 70) {
    status = ScanStatus.MALICIOUS;
  } else if (finalScore >= 30) {
    status = ScanStatus.SUSPICIOUS;
  }
  
  // Generate generic protection advice
  if (status === ScanStatus.MALICIOUS) {
    advice.push("Do NOT click this link or submit any user names, passwords, or payment cards.");
    advice.push("Close the tab immediately and delete the messaging/email thread where you received it.");
    advice.push("Report this URL to Google Safe Browsing and anti-phishing coalitions.");
  } else if (status === ScanStatus.SUSPICIOUS) {
    advice.push("Proceed with severe caution. Verify the sender address and ask the vendor directly through official channels.");
    advice.push("Look out for urgent language, grammatical errors, or requests to bypass security protocols.");
    advice.push("Ensure you have a trustworthy Password Manager active; they will refuse to auto-fill credentials on fake domains.");
  } else {
    advice.push("This link appears safe heuristically, but verify who sent it to you anyway.");
    advice.push("Never type your credentials unless you are certain of the exact web address (SSL lock icon and true brand domain).");
  }

  // Create detailed list of items for UI
  const details: HeuristicDetail[] = [
    {
      label: "SSL Security (HTTPS)",
      value: hasHttps ? "HTTPS Active" : "No HTTPS Check",
      status: hasHttps ? "safe" : "danger",
      description: hasHttps ? "Connection is encrypted using SSL/TLS." : "Connection is completely unencrypted. Data can be snooped.",
    },
    {
      label: "Direct IP Access",
      value: isIpAddress ? "Using Direct IP" : "Domain Registered",
      status: isIpAddress ? "danger" : "safe",
      description: isIpAddress ? "URL targets a direct IP hosting server, highly indicative of malicious setups." : "URL resolves standard DNS hostnames.",
    },
    {
      label: "Redirection / Shortener",
      value: isShortener ? "Short URL Found" : "Standard Domain",
      status: isShortener ? "warning" : "safe",
      description: isShortener ? "Obfuscates original link. Click targets are concealed." : "Resolves standard readable domains.",
    },
    {
      label: "Subdomain Nesting",
      value: subdomainCount > 0 ? `${subdomainCount} subdomains` : "None / Standard",
      status: subdomainCount >= 3 ? "danger" : subdomainCount > 0 ? "warning" : "safe",
      description: `Count of host components preceding actual domain registration. Currently: ${subdomainCount}.`,
    },
    {
      label: "Domain Hyphens",
      value: `${hyphenCount} Hyphen(s)`,
      status: hyphenCount >= 3 ? "danger" : hyphenCount >= 1 ? "warning" : "safe",
      description: `Excessive hyphens in the site name is a classic signature of phishing registries. Found: ${hyphenCount}.`,
    },
    {
      label: "Brand Impersonation Status",
      value: brandImpersonationDetected ? `Impersonating: ${targetBrand}` : "No Mimicry",
      status: brandImpersonationDetected ? "danger" : "safe",
      description: brandImpersonationDetected 
        ? `The site contains the brand label '${targetBrand}', but resolves to a completely unauthorized domain.` 
        : "No known brand spoofing patterns identified heuristically.",
    }
  ];

  return {
    url: rawUrl,
    status,
    score: finalScore,
    reasons,
    advice,
    heuristics: {
      hasHttps,
      isIpAddress,
      isShortener,
      suspiciousKeywordsFound: matchedKeywords,
      subdomainCount,
      hyphenCount,
      brandImpersonationDetected,
      domainEntropy,
    },
    details,
    aiAnalysisUsed: false,
    analysisTimestamp: new Date().toISOString(),
    threatType: brandImpersonationDetected ? "Brand Impersonation" : (status === ScanStatus.MALICIOUS ? "Deceptive Portal" : undefined),
    targetBrand: brandImpersonationDetected ? targetBrand : undefined,
  };
}

// -----------------------------------------------------
// Core API endpoints
// -----------------------------------------------------

// Analyze URL endpoint (POST /api/scan)
app.post("/api/scan", async (req: Request, res: Response) => {
  const { url } = req.body;
  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Please provide a valid 'url' string inside the request body." });
  }

  // Calculate Heuristics first (our solid fallback baseline)
  const result: ScanResult = scanHeuristics(url);

  // If Gemini is available, elevate with advanced AI analysis!
  if (ai) {
    try {
      // Setup the structured output schema
      const responseSchema = {
        type: Type.OBJECT,
        properties: {
          isPhishing: {
            type: Type.BOOLEAN,
            description: "True if this URL is likely malicious, suspicious, or designed as a scam.",
          },
          threatType: {
            type: Type.STRING,
            description: "Specific phishing type, e.g., 'Credential Harvesting', 'Social Engineering Portal', 'Malware Distribution', 'Brand Impersonation', 'Fake Invoice Scam', or 'Legitimate Domain'.",
          },
          targetBrand: {
            type: Type.STRING,
            description: "The name of the company or service spoofed (e.g., PayPal, Netflix, Google) or 'None'.",
          },
          confidenceScore: {
            type: Type.INTEGER,
            description: "Confidence level of analysis between 0 and 100.",
          },
          aiReasons: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Specific observations detailing how the domain, subdomain, characters, or tld attempts deception.",
          },
          aiAdvice: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Safety guidelines specialized for this precise type of link.",
          },
        },
        required: ["isPhishing", "threatType", "targetBrand", "confidenceScore", "aiReasons", "aiAdvice"],
      };

      const prompt = `Perform a rigid cybersecurity analysis of the following URL to detect Phishing or malicious scams.
URL: ${url}

Baseline Heuristic findings:
- Secure connection (HTTPS): ${result.heuristics.hasHttps ? 'Yes' : 'No'}
- Directly targeting IP host: ${result.heuristics.isIpAddress ? 'Yes' : 'No'}
- Using redirection shortener: ${result.heuristics.isShortener ? 'Yes' : 'No'}
- Nested Subdomains count: ${result.heuristics.subdomainCount}
- Hostname Hyphen count: ${result.heuristics.hyphenCount}
- Potential Brand Impersonated: ${result.targetBrand || "None Map"}
- Suspect keywords parsed: ${result.heuristics.suspiciousKeywordsFound.join(", ") || "None"}
- Domain string entropy score: ${result.heuristics.domainEntropy}

Search for Cyrillic homoglyph look-alikes, sneaky domain registration extensions, fake login credentials portals, or tricky subdomains mimicking premium services. Make explanations very direct, technical, and objective.`;

      const aiResponse = await ai.models.generateContent({
        model: "gemini-3.5-flash",
        contents: prompt,
        config: {
          responseMimeType: "application/json",
          responseSchema,
          systemInstruction: "You are a professional threat-hunting URL parser. Analyze domain structure, visual trickery, and brand spoofing. Return extreme precision analytics.",
        },
      });

      const responseText = aiResponse.text?.trim() || "{}";
      const aiData = JSON.parse(responseText);

      // Merge results! We leverage the AI analysis to enrich the heuristics
      result.aiAnalysisUsed = true;
      if (aiData.isPhishing !== undefined) {
        // Compute adjusted AI score: 
        // We blending heuristics score and AI confidence
        let finalScore = result.score;
        if (aiData.isPhishing) {
          // AI says yes. Score should be high (at least 75 if confident, or scale)
          const aiWeighted = aiData.confidenceScore || 80;
          finalScore = Math.max(result.score, aiWeighted, 75);
        } else {
          // AI says safe. If heuristic detected highly concrete items (like brand impersonation or direct IP), we maintain some threat score, but we can lower general keyword noise if AI certifies it's safe (e.g. PayPal developer sandbox).
          if (!result.heuristics.brandImpersonationDetected && !result.heuristics.isIpAddress) {
            finalScore = Math.min(result.score, 25); // AI clears it
          }
        }

        result.score = finalScore;
        
        // Re-evaluate category status based on combined score
        if (result.score >= 70) {
          result.status = ScanStatus.MALICIOUS;
        } else if (result.score >= 30) {
          result.status = ScanStatus.SUSPICIOUS;
        } else {
          result.status = ScanStatus.SAFE;
        }

        // Incorporate AI Reasons and Advice
        if (aiData.aiReasons && Array.isArray(aiData.aiReasons)) {
          // Keep distinct reasons
          result.reasons = [...new Set([...aiData.aiReasons, ...result.reasons])];
        }

        if (aiData.aiAdvice && Array.isArray(aiData.aiAdvice)) {
          result.advice = [...new Set([...aiData.aiAdvice, ...result.advice])];
        }

        if (aiData.threatType && aiData.threatType !== "None") {
          result.threatType = aiData.threatType;
        }

        if (aiData.targetBrand && aiData.targetBrand !== "None") {
          result.targetBrand = aiData.targetBrand;
          
          // Update details layout brand card to include AI findings
          const brandIndex = result.details.findIndex(d => d.label === "Brand Impersonation Status");
          if (brandIndex !== -1) {
            result.details[brandIndex].value = `Impersonating: ${aiData.targetBrand}`;
            result.details[brandIndex].status = "danger";
            result.details[brandIndex].description = `AI threat models confirmed that this site utilizes deceptive elements to spoof authentic services of ${aiData.targetBrand}.`;
          }
        }
      }

    } catch (aiError) {
      console.error("Gemini Scan Enrichment failed (running on robust heuristics fallback):", aiError);
      // Fail gracefully: result is already populated with heuristic scan information!
    }
  }

  return res.json(result);
});

// Setup development server or production assets
async function start() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    // Mount Vite's middleware
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req: Request, res: Response) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Express server running at Port ${PORT}`);
  });
}

start();
