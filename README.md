# ShieldLink Phishing URL Detector 🔐

An advanced, interactive cybersecurity dashboard designed to scan, audit, and analyze potentially suspicious or malicious URLs. ShieldLink uses direct multi-tier heuristic calculators backed by powerful server-side Gemini Generative AI threat analysis to provide real-time confidence indexing, risk scores, threat tags, and detailed protective advice.

---

## 🚀 Key Features

*   **⚡ Smart Multi-Tier Heuristics Engine**: Evaluates domain structures instantly:
    *   **SSL Security**: Detects missing HTTPS / unencrypted ports.
    *   **Direct IP Targets**: Instantly flags raw IPs masquerading as authentic hostnames.
    *   **Redirection Masking**: Flags shortener platforms (e.g. `bit.ly`, `tinyurl.com`).
    *   **Subdomain Nesting**: Analyzes excessive labels indicating visual brand camouflage.
    *   **String Entropy Assessment**: Uses Shannon Entropy math to catch randomized domain generation algorithms (DGAs).
*   **🧠 Neural Gemini AI Enrichment**: Integrates server-side Gemini 3.5 Models to identify visual homoglyphs (Cyrillic look-alikes), typo-squatting, and complex brand spoofing.
*   **🎨 Sleek Cyberpunk UI / Slate Theme**: High-contrast, responsive interface equipped with circular risk gauges, animation-staggered loading sequences, and direct experimentation presets.
*   **📊 Security Telemetry & Analytics Logs**: Stores previous audit histories locally inside your browser using `localStorage`.

---

## 🛠️ Tech Stack & Architecture

- **Frontend Framework**: React 19, TypeScript, Vite, Tailwind CSS, Motion Animations.
- **Backend Service**: Node.js Express Server proxying API requests and running background scanners.
- **Language**: TypeScript configured with rigid static typing and type imports.
- **AI Integrations**: Server-side `@google/genai` Node client library (strictly secured, never exposed to client browsers).

---

## 📁 System Structure Overview

```text
├── package.json         # Scripts, workspace modules, and package dependencies
├── server.ts            # Node.js backend running Express and Gemini pipelines
├── vite.config.ts       # SPA development bundler settings
├── tsconfig.json        # Strict TypeScript compiler guidelines
├── index.html           # Main browser portal entry
└── src/
    ├── main.tsx         # Virtual DOM React initial booter
    ├── App.tsx          # Sleek interface dashboard layout, state managers, and presets
    ├── index.css        # Space Grotesk & Inter typeface sheets + Tailwind variables
    └── types.ts         # Shared structures, status enums, and diagnostic details
```

---

## ⚙️ Running Locally

Follow these brief steps to download, install dependencies, and launch ShieldLink on your machine:

### 1. Prerequisite Checklist
Ensure you have the following installed utility engines:
*   [Node.js](https://nodejs.org/) (Version v18+ recommended)
*   [npm](https://www.npmjs.com/) or another package manager (like `yarn` / `pnpm`)

### 2. Set Up Environment Variables
Create a `.env` file in the root directory based on the `.env.example` blueprint:
```bash
GEMINI_API_KEY="YOUR_GOOGLE_GEMINI_KEY"
```
*(Optional: If no Gemini API key is provided, the application automatically triggers Heuristic-Only safety mode as a robust offline fallback!)*

### 3. Install Dependencies
Run the command depending on your compiler package:
```bash
npm install
```

### 4. Boot Dev Environment
Start the development server with Hot Page updates:
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) inside your web browser.

### 5. Build for Production Execution
Generate static builds and bundled CommonJS Node targets:
```bash
npm run build
npm start
```

---

## 🚨 Ethical Disclosure

This application is provided exclusively for **cybersecurity education and defensive awareness**. It must never be used to construct phishing materials, support hacking, host deceitful portals, or perform unlawful system intrusions. Let's build a safer internet!
