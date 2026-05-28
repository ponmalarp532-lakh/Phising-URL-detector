/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect } from "react";
import { 
  ShieldCheck, 
  ShieldAlert, 
  ShieldX, 
  Search, 
  History, 
  AlertTriangle, 
  CheckCircle2, 
  Lock, 
  Cpu, 
  Globe, 
  Activity, 
  Terminal, 
  HelpCircle, 
  ExternalLink,
  RefreshCw,
  Clock,
  BookOpen,
  Clipboard,
  AlertCircle
} from "lucide-react";
import { motion, AnimatePresence } from "motion/react";
import { ScanStatus, ScanResult, RecentScan } from "./types";

// Safe loading messages for beautiful micro-animation feedback
const LOADING_MESSAGES = [
  "Parsing URL components & protocol scheme...",
  "Evaluating SSL certificates & connection security...",
  "Scanning host address for direct IP signatures...",
  "Detecting URL masking & registered redirection shorteners...",
  "Analyzing subdomains nesting depth...",
  "Heuristically counting visual hyphens & string anomalies...",
  "Executing Shannon Entropy calculation on main domain...",
  "Screening for visual typo-squatting & look-alike brands...",
  "Consulting server-side Gemini AI models for threat intelligence...",
  "Assembling security advisory protocols..."
];

// Curated preset URLs for easy training and experimentation
const PRESET_URLS = [
  {
    url: "https://www.paypal.com",
    label: "Genuine PayPal Domain",
    type: "safe"
  },
  {
    url: "http://security-verify-login.online/paypal",
    label: "PayPal Brand Impersonation",
    type: "suspicious"
  },
  {
    url: "http://192.168.1.104/secure/account-billing/update-password.html",
    label: "Direct Host IP & Trap",
    type: "malicious"
  },
  {
    url: "https://bit.ly/3gXp9q2-verify",
    label: "Link Obfuscation Mask",
    type: "suspicious"
  }
];

export default function App() {
  const [inputUrl, setInputUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMessageIndex, setLoadingMessageIndex] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recentScans, setRecentScans] = useState<RecentScan[]>([]);
  const [copiedUrl, setCopiedUrl] = useState(false);

  // Rotate loading messages
  useEffect(() => {
    let interval: any;
    if (loading) {
      interval = setInterval(() => {
        setLoadingMessageIndex((prev) => (prev + 1) % LOADING_MESSAGES.length);
      }, 1000);
    } else {
      setLoadingMessageIndex(0);
    }
    return () => clearInterval(interval);
  }, [loading]);

  // Load recent scans from localStorage
  useEffect(() => {
    try {
      const stored = localStorage.getItem("phishing_scan_history");
      if (stored) {
        setRecentScans(JSON.parse(stored));
      }
    } catch (e) {
      console.warn("Could not retrieve scan history from localStorage", e);
    }
  }, []);

  const saveToHistory = (url: string, status: ScanStatus, score: number) => {
    const newScan: RecentScan = {
      url,
      status,
      score,
      timestamp: new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    };

    setRecentScans((prev) => {
      // Avoid duplicate consecutive scans of the same URL in history
      const filtered = prev.filter((item) => item.url !== url);
      const updated = [newScan, ...filtered].slice(0, 6); // Keep 6 items in sidebar
      try {
        localStorage.setItem("phishing_scan_history", JSON.stringify(updated));
      } catch (e) {
        console.warn("Could not store history", e);
      }
      return updated;
    });
  };

  const handleScan = async (urlToScan?: string) => {
    const target = (urlToScan || inputUrl).trim();
    if (!target) {
      setError("Please input a target URL string to analyze.");
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ url: target })
      });

      if (!response.ok) {
        throw new Error(`Server responded with error status: ${response.status}`);
      }

      const data: ScanResult = await response.json();
      setResult(data);
      saveToHistory(data.url, data.status, data.score);
    } catch (err: any) {
      console.error(err);
      setError(err.message || "An unexpected network error occurred. Ensure the server is online.");
    } finally {
      setLoading(false);
    }
  };

  const clearHistory = () => {
    setRecentScans([]);
    localStorage.removeItem("phishing_scan_history");
  };

  const copyUrlToClipboard = (url: string) => {
    navigator.clipboard.writeText(url);
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 2000);
  };

  // Status visual themes helper for dynamic visual feedback
  const getStatusConfig = (status: ScanStatus) => {
    switch (status) {
      case ScanStatus.SAFE:
        return {
          textColor: "text-emerald-400",
          barColor: "bg-emerald-500",
          borderColor: "border-emerald-500/20",
          badgeBg: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
          text: "SAFE",
          desc: "This domain does not trigger any suspect fingerprints and appears legitimate under our current threat models."
        };
      case ScanStatus.SUSPICIOUS:
        return {
          textColor: "text-amber-400",
          barColor: "bg-amber-500",
          borderColor: "border-amber-500/20",
          badgeBg: "bg-amber-500/10 text-amber-400 border-amber-500/20",
          text: "SUSPICIOUS",
          desc: "Warning signs identified. Contains keywords, subdomains, or obfuscated structures standard in redirection traps."
        };
      case ScanStatus.MALICIOUS:
        return {
          textColor: "text-rose-500",
          barColor: "bg-rose-500",
          borderColor: "border-rose-500/20",
          badgeBg: "bg-rose-500/10 text-rose-450 border-rose-500/20",
          text: "MALICIOUS",
          desc: "Critical threat mismatch or cyber spoofing signature recognized. High probability of phishing or scam intent."
        };
    }
  };

  return (
    <div id="phishing_app" className="min-h-screen bg-slate-950 text-slate-200 flex flex-col font-sans overflow-x-hidden selection:bg-indigo-500 selection:text-white">
      
      {/* Sleek Top Navigation Header */}
      <nav className="h-16 border-b border-slate-850 flex items-center justify-between px-6 md:px-8 bg-slate-900/50 backdrop-blur-md sticky top-0 z-40">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 bg-indigo-600 rounded flex items-center justify-center font-bold text-white shadow-lg shadow-indigo-600/30">
            S
          </div>
          <span className="text-lg font-bold tracking-tight text-white font-display">
            SHIELD<span className="text-indigo-400 font-light">LINK</span>
          </span>
        </div>
        
        <div className="flex items-center gap-6 text-xs font-mono font-medium text-slate-400">
          <span className="text-indigo-400 border-b-2 border-indigo-500 h-16 flex items-center px-1.5 uppercase tracking-wider">
            Analyzer
          </span>
          <span 
            className="hover:text-slate-200 cursor-pointer hidden sm:flex items-center gap-1.5 uppercase tracking-wider transition-colors"
            onClick={() => {
              setInputUrl("https://www.paypal.com");
              handleScan("https://www.paypal.com");
            }}
          >
            Threat Database
          </span>
          <div className="h-8 w-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-xs text-indigo-400 font-mono" title="JD Project Sandbox">
            JD
          </div>
        </div>
      </nav>

      {/* Main Core Layout Grid split */}
      <div className="flex flex-1 flex-col lg:flex-row overflow-hidden w-full max-w-7xl mx-auto">
        
        {/* Sidebar Frame */}
        <aside className="w-full lg:w-64 border-b lg:border-b-0 lg:border-r border-slate-850 bg-slate-950/20 p-6 flex flex-col gap-6 shrink-0">
          
          {/* Section 1: System Health Indicators */}
          <div className="border-b border-slate-900 pb-5">
            <label className="text-[10px] uppercase tracking-widest text-slate-500 font-bold mb-4 block font-mono">
              System Health
            </label>
            <div className="space-y-3 font-sans">
              <div className="flex justify-between items-center text-xs">
                <span className="text-slate-400">Threat Engine</span>
                <span className="text-emerald-500 flex items-center gap-1.5 font-semibold">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse"></span>
                  Active
                </span>
              </div>
              <div className="flex justify-between items-center text-xs">
                <span className="text-slate-400">Database Signatures</span>
                <span className="text-slate-300 font-mono">v.24.11.4</span>
              </div>
              <div className="flex justify-between items-center text-xs">
                <span className="text-slate-400">Cognitive AI Pipeline</span>
                <span className="text-indigo-400 font-semibold font-mono">Gemini Flash</span>
              </div>
            </div>
          </div>

          {/* Section 2: Recent Scan History Panel lists */}
          <div className="flex-1 flex flex-col gap-3 min-h-[140px]">
            <div className="flex items-center justify-between">
              <label className="text-[10px] uppercase tracking-widest text-slate-500 font-bold font-mono">
                Recent Scans
              </label>
              {recentScans.length > 0 && (
                <button
                  onClick={clearHistory}
                  className="text-[9px] uppercase tracking-wider text-slate-600 hover:text-rose-400 transition-colors font-mono cursor-pointer"
                >
                  Clear history
                </button>
              )}
            </div>

            <div className="space-y-3 overflow-y-auto max-h-[220px] pr-1">
              {recentScans.length === 0 ? (
                <div className="p-4 rounded-xl border border-dashed border-slate-900 text-center text-slate-600 text-xs">
                  No previous audit records logged.
                </div>
              ) : (
                recentScans.map((scan, idx) => {
                  const isMalicious = scan.status === ScanStatus.MALICIOUS;
                  const isSuspicious = scan.status === ScanStatus.SUSPICIOUS;
                  const colorClass = isMalicious ? "text-rose-500" : isSuspicious ? "text-amber-500" : "text-emerald-500";
                  const statusDesc = isMalicious ? "Malicious" : isSuspicious ? "Suspicious" : "Safe";

                  return (
                    <div 
                      key={idx}
                      onClick={() => {
                        setInputUrl(scan.url);
                        handleScan(scan.url);
                      }}
                      className="group cursor-pointer p-2.5 bg-slate-900/30 hover:bg-slate-900 rounded-lg border border-transparent hover:border-slate-800 transition-all"
                    >
                      <div className="text-xs font-semibold text-slate-300 truncate group-hover:text-indigo-400 transition-colors" title={scan.url}>
                        {scan.url}
                      </div>
                      <div className={`text-[10px] ${colorClass} font-mono mt-0.5 flex justify-between gap-2`}>
                        <span>{statusDesc}</span>
                        <span className="text-slate-600 text-[9px]">{scan.timestamp}</span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Action Call for pro simulation */}
          <div className="bg-indigo-500/5 p-4 rounded-xl border border-indigo-500/10 mt-auto">
            <p className="text-xs text-indigo-300 leading-relaxed font-medium">
              Academic Cybersecurity Sandbox. Powered by server-side Gemini threat parser.
            </p>
          </div>

        </aside>

        {/* Main Content Area */}
        <main className="flex-1 p-6 md:p-8 flex flex-col gap-8 overflow-y-auto min-w-0">
          
          {/* URL Input Area and header */}
          <div className="flex flex-col gap-2">
            <h1 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight font-display">
              Phishing URL Detector
            </h1>
            <p className="text-slate-400 text-sm">
              Enter a URL to analyze potential security risks, brand impersonation schemes, and mask techniques.
            </p>

            <div className="mt-4 relative group">
              <input
                id="url_input"
                type="text"
                value={inputUrl}
                disabled={loading}
                onChange={(e) => {
                  setInputUrl(e.target.value);
                  if (error) setError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleScan();
                }}
                className="w-full bg-slate-900 border border-slate-800 focus:border-indigo-500 rounded-xl py-4.5 pl-6 pr-40 text-slate-200 placeholder:text-slate-600 focus:outline-none transition-all shadow-2xl font-mono text-sm leading-none"
                placeholder="https://paypal-security-signin.online/redirect"
              />
              <div className="absolute right-2.5 top-2.5 bottom-2.5">
                <button
                  id="scan_button"
                  disabled={loading}
                  onClick={() => handleScan()}
                  className="h-full px-6 bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-800 disabled:cursor-not-allowed disabled:text-slate-500 text-white rounded-lg font-bold text-xs uppercase tracking-wider shadow-lg shadow-indigo-500/20 transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-98"
                >
                  {loading ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      <span>Scanning...</span>
                    </>
                  ) : (
                    <>
                      <Search className="w-3.5 h-3.5" />
                      <span>Scan URL</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {error && (
              <motion.div 
                initial={{ opacity: 0, y: -4 }} 
                animate={{ opacity: 1, y: 0 }} 
                className="mt-3 p-3.5 bg-rose-950/20 border border-rose-900/30 rounded-xl text-rose-400 text-xs flex items-start gap-2.5"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-500" />
                <span>{error}</span>
              </motion.div>
            )}
          </div>

          {/* Quick Sandbox preset items row */}
          <div className="flex flex-col gap-2 p-4 bg-slate-900/30 border border-slate-900 rounded-xl">
            <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 font-mono">
              Curated Diagnostic Presets (Click to test)
            </span>
            <div className="flex flex-wrap gap-2.5">
              {PRESET_URLS.map((preset, idx) => (
                <button
                  key={idx}
                  onClick={() => {
                    setInputUrl(preset.url);
                    handleScan(preset.url);
                  }}
                  disabled={loading}
                  className="px-3.5 py-2 bg-slate-900/60 hover:bg-slate-900 hover:border-slate-700 border border-slate-850 rounded-lg text-xs cursor-pointer font-sans transition-all flex items-center gap-2 max-w-sm"
                >
                  <span className="font-semibold text-slate-300 truncate max-w-[140px]">{preset.label}</span>
                  <span className="text-[10.5px] text-slate-500 font-mono truncate max-w-[180px]">{preset.url}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Results grid rendering */}
          <div className="flex-1 flex flex-col gap-6">

            {/* Loading Overlay */}
            {loading && (
              <motion.div 
                initial={{ opacity: 0, scale: 0.99 }}
                animate={{ opacity: 1, scale: 1 }}
                className="bg-slate-900 rounded-2xl border border-slate-800 p-10 min-h-[360px] flex flex-col items-center justify-center text-center relative overflow-hidden"
              >
                {/* Horizontal scanning light beam */}
                <div className="absolute inset-x-0 h-0.5 bg-indigo-500/20 shadow-[0_0_12px_rgba(99,102,241,0.6)] top-0 animate-[scan_2.3s_infinite]" />

                <div className="relative mb-6">
                  <div className="w-16 h-16 rounded-full border border-dashed border-indigo-500/20 flex items-center justify-center animate-[spin_12s_linear_infinite]" />
                  <div className="absolute inset-3 bg-radial from-indigo-500/10 to-transparent rounded-full flex items-center justify-center">
                    <Activity className="w-6 h-6 text-indigo-400" />
                  </div>
                </div>

                <h3 className="text-base font-semibold tracking-tight text-white mb-1.5 uppercase font-mono">
                  Performing Structural Threat Audit
                </h3>

                <div className="h-5 overflow-hidden max-w-xs w-full mx-auto mb-5">
                  <AnimatePresence mode="wait">
                    <motion.p 
                      key={loadingMessageIndex}
                      initial={{ y: 15, opacity: 0 }}
                      animate={{ y: 0, opacity: 1 }}
                      exit={{ y: -15, opacity: 0 }}
                      transition={{ duration: 0.25 }}
                      className="text-xs text-indigo-400 font-mono truncate"
                    >
                      {LOADING_MESSAGES[loadingMessageIndex]}
                    </motion.p>
                  </AnimatePresence>
                </div>

                <div className="w-48 h-1 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                  <div className="h-full bg-indigo-600 rounded-full w-4/5 animate-[pulse_1.5s_infinite]" />
                </div>
              </motion.div>
            )}

            {/* Analysis details template blocks when results exist */}
            {!loading && result && (
              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                className="grid grid-cols-12 gap-6"
              >
                
                {/* Visual Status Card */}
                <div className="col-span-12 md:col-span-4 bg-slate-900 rounded-2xl border border-slate-800 p-6 flex flex-col items-center justify-center text-center relative overflow-hidden shadow-xl">
                  {/* Absolute top border with theme-based status color bar */}
                  <div className={`absolute top-0 left-0 right-0 h-1.5 ${getStatusConfig(result.status).barColor}`} />
                  
                  <div className="mb-5 mt-2">
                    <div className={`text-6xl font-black ${getStatusConfig(result.status).textColor} font-display`}>
                      {result.score}
                    </div>
                    <div className="text-slate-500 font-bold tracking-widest text-[9px] uppercase mt-1.5 font-mono">
                      Risk Score Index
                    </div>
                  </div>

                  <div className={`px-4.5 py-1 ${getStatusConfig(result.status).badgeBg} border rounded-full text-[10.5px] font-black tracking-widest uppercase mb-4`}>
                    {result.status}
                  </div>

                  <p className="text-slate-400 text-xs px-2.5 leading-relaxed">
                    {getStatusConfig(result.status).desc}
                  </p>
                </div>

                {/* Breakdown details list Card */}
                <div className="col-span-12 md:col-span-8 bg-slate-900 rounded-2xl border border-slate-800 flex flex-col overflow-hidden shadow-xl">
                  
                  <div className="border-b border-slate-850 p-6 flex justify-between items-center bg-slate-900/50">
                    <h3 className="text-sm font-bold text-white uppercase tracking-wider font-mono">
                      Threat Breakdown
                    </h3>
                    <span className="text-[10px] text-slate-500 font-mono">
                      Heuristic Trust: 94.2%
                    </span>
                  </div>

                  <div className="flex-1 p-6 grid grid-cols-1 sm:grid-cols-2 gap-8 bg-slate-900/10">
                    
                    {/* Left Column: List of Detection reasons */}
                    <div className="space-y-4">
                      <h4 className="text-[10px] font-bold text-slate-500 uppercase tracking-widest font-mono">
                        Detection Reasons
                      </h4>
                      <ul className="space-y-3.5 max-h-[220px] overflow-y-auto pr-1">
                        {result.reasons.length === 0 ? (
                          <li className="flex gap-2.5 text-xs text-slate-400">
                            <span className="text-emerald-400 font-bold">✓</span>
                            <span>No hazardous indicators flagged. Normal URL pattern properties.</span>
                          </li>
                        ) : (
                          result.reasons.map((reason, idx) => (
                            <li key={idx} className="flex gap-2.5 text-xs text-slate-300 leading-relaxed">
                              <span className="text-rose-500 font-bold shrink-0">✕</span>
                              <span>{reason}</span>
                            </li>
                          ))
                        )}
                      </ul>
                    </div>

                    {/* Right Column: Protective Advice Card */}
                    <div className="space-y-4">
                      <h4 className="text-[10px] font-bold text-slate-500 uppercase tracking-widest font-mono">
                        Security Advice
                      </h4>
                      <div className="bg-slate-950 rounded-xl p-4 border border-slate-850">
                        <p className="text-[11px] text-slate-400 leading-relaxed">
                          <strong className="text-indigo-400">Protective protocol:</strong>
                        </p>
                        <div className="mt-3 space-y-2.5">
                          {result.advice.map((adviceStr, idx) => (
                            <p key={idx} className="text-[11px] text-slate-400 leading-relaxed flex items-start gap-2">
                              <span className="text-indigo-400 font-bold text-[10px] mt-0.5">•</span>
                              <span>{adviceStr}</span>
                            </p>
                          ))}
                        </div>
                      </div>
                    </div>

                  </div>

                  {/* Actions / Info bar */}
                  <div className="bg-slate-950 p-4 border-t border-slate-850 flex flex-wrap justify-between items-center gap-3">
                    <span className="text-[10px] text-slate-500 font-mono flex items-center gap-1.5">
                      <Activity className="w-3 h-3 text-indigo-400" />
                      {result.aiAnalysisUsed ? "⚡ GEMINI INTEGRATION ACTIVE" : "✓ DISCOVERY COMPLETED"}
                    </span>
                    <div className="flex gap-4">
                      <button 
                        onClick={() => copyUrlToClipboard(result.url)}
                        className="text-[10.5px] text-indigo-450 font-bold uppercase hover:text-indigo-400 font-mono tracking-wider cursor-pointer active:scale-95 transition-all"
                      >
                        {copiedUrl ? "Copied!" : "Export Report Link"}
                      </button>
                      <a
                        href={result.url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[10.5px] text-slate-400 hover:text-white font-bold uppercase font-mono tracking-wider transition-colors"
                      >
                        Inspect URL
                      </a>
                    </div>
                  </div>

                </div>

                {/* Decoupled Live Network Telemetry metrics */}
                <div className="col-span-12 bg-slate-900 rounded-2xl border border-slate-800 p-6 flex flex-col gap-4 shadow-xl">
                  <div className="flex justify-between items-center border-b border-slate-800 pb-3">
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
                      <Cpu className="w-4 h-4 text-indigo-400" />
                      <span>Security Telemetry Metrics</span>
                    </h3>
                    <span className="text-[10px] text-slate-500 font-mono">Real-time Check</span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    {result.details.map((detail, idx) => {
                      let statusLineColor = "bg-emerald-500";
                      let statusBg = "bg-emerald-500/10 border-emerald-500/20 text-emerald-400";
                      
                      if (detail.status === "warning") {
                        statusLineColor = "bg-amber-500";
                        statusBg = "bg-amber-500/10 border-amber-500/20 text-amber-300";
                      } else if (detail.status === "danger") {
                        statusLineColor = "bg-rose-500";
                        statusBg = "bg-rose-500/10 border-rose-500/20 text-rose-450";
                      }

                      return (
                        <div key={idx} className="bg-slate-950/40 border border-slate-850 p-4.5 rounded-xl relative overflow-hidden flex flex-col gap-2 transition-transform duration-150 hover:-translate-y-0.5">
                          <div className={`absolute top-0 left-0 w-1 h-full ${statusLineColor}`} />
                          <div className="pl-3.5 flex items-center justify-between gap-3">
                            <span className="text-xs font-bold text-slate-200">{detail.label}</span>
                            <span className={`px-1.5 py-0.5 rounded text-[9.5px] uppercase border font-mono tracking-wider ${statusBg}`}>
                              {String(detail.value)}
                            </span>
                          </div>
                          <p className="pl-3.5 text-[10.5px] text-slate-400 leading-relaxed font-sans mt-0.5">
                            {detail.description}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                </div>

              </motion.div>
            )}

            {/* Zero State / Welcome card when no URL has been audited yet */}
            {!loading && !result && (
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="bg-slate-900/40 border border-slate-800 rounded-2xl p-10 flex flex-col items-center justify-center text-center relative overflow-hidden min-h-[380px] shadow-xl"
              >
                {/* Horizontal clean border accent line */}
                <div className="absolute top-0 left-1/2 -translate-x-1/2 w-48 h-[1px] bg-gradient-to-r from-transparent via-indigo-500/35 to-transparent"></div>
                
                <div className="p-4 bg-indigo-950/20 border border-indigo-900/20 rounded-2xl mb-5 shadow-inner">
                  <ShieldCheck className="w-10 h-10 text-indigo-400 animate-pulse" />
                </div>

                <h2 className="text-lg md:text-xl font-bold tracking-tight text-white mb-2 leading-tight">
                  Ready to Audit Link Security
                </h2>
                <p className="text-xs text-slate-400 max-w-sm mx-auto mb-8 leading-relaxed">
                  Enter any suspected URL or activate a curate preset string in the console above to run security evaluations.
                </p>

                {/* Structured features specs indicator */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-5 max-w-xl w-full text-left">
                  <div className="p-4 rounded-xl border border-slate-850 bg-slate-950/20 flex flex-col gap-2">
                    <Globe className="w-4 h-4 text-indigo-400" />
                    <span className="text-xs font-bold text-slate-300">Mask Checks</span>
                    <p className="text-[10.5px] text-slate-500 leading-snug">
                      Inspects redirection shorteners and missing SSL encryption algorithms.
                    </p>
                  </div>
                  <div className="p-4 rounded-xl border border-slate-850 bg-slate-950/20 flex flex-col gap-2">
                    <Terminal className="w-4 h-4 text-amber-500" />
                    <span className="text-xs font-bold text-slate-300">Form Spoilers</span>
                    <p className="text-[10.5px] text-slate-500 leading-snug">
                      Flags login, support and billing credentials request links in unauthorized domains.
                    </p>
                  </div>
                  <div className="p-4 rounded-xl border border-slate-850 bg-slate-950/20 flex flex-col gap-2">
                    <Cpu className="w-4 h-4 text-purple-400" />
                    <span className="text-xs font-bold text-slate-300">Gemini Neural</span>
                    <p className="text-[10.5px] text-slate-500 leading-snug">
                      Leverages generative models to examine character typos and visual homoglyphs.
                    </p>
                  </div>
                </div>

              </motion.div>
            )}

          </div>

        </main>

      </div>

      {/* Persistence educational guidelines footer with ethics disclosures */}
      <footer id="app_footer" className="border-t border-slate-850 bg-slate-900/20 py-8 px-6 font-sans text-xs">
        <div className="max-w-7xl mx-auto flex flex-col gap-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6.5">
            
            {/* Column 1: Educational Scope & Ethics */}
            <div className="flex flex-col gap-2.5">
              <span className="font-mono text-[10px] text-rose-450 uppercase tracking-widest flex items-center gap-1.5 font-bold">
                <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0" />
                <span>Ethical Usage Protocol</span>
              </span>
              <p className="text-slate-400 leading-relaxed text-[11px]">
                This detector is furnished strictly for <strong>educational and protection awareness</strong>. We do not provide, support, or authorize any tools configured for hosting phishing attacks or executing unauthorized system intrusions. Always practice safety.
              </p>
            </div>

            {/* Column 2: Tips for Manual URL Analysis */}
            <div className="flex flex-col gap-2.5">
              <span className="font-mono text-[10px] text-indigo-455 uppercase tracking-widest flex items-center gap-1.5 font-bold text-indigo-400">
                <HelpCircle className="w-4 h-4 text-indigo-400 shrink-0" />
                <span>Manual Verification Check</span>
              </span>
              <p className="text-slate-400 leading-relaxed text-[11px]">
                Always read a domain name from right to left! Identify the top-level domain extension (like <code>.com</code> or <code>.org</code>) and look backward. The segment directly to its left is the actual owner. Ignore previous subdomains during registry identification.
              </p>
            </div>

            {/* Column 3: Summary or Developer Credit */}
            <div className="flex flex-col gap-2.5">
              <span className="font-mono text-[10px] text-slate-400 uppercase tracking-widest flex items-center gap-1.5 font-bold">
                <Activity className="w-4 h-4 text-slate-500 shrink-0" />
                <span>Security Engine Telemetry</span>
              </span>
              <p className="text-slate-400 leading-relaxed text-[11px]">
                Heuristic analyzer compiles multi-tier checklists based on real-world cybersecurity playbooks: analyzing nesting counts, domain entropy, character similarity, and visual brand mimicry. Backed by Gemini API.
              </p>
            </div>

          </div>

          <div className="pt-6 border-t border-slate-850/60 flex flex-col sm:flex-row justify-between items-center gap-3.5 text-slate-500 text-[10.5px]">
            <span>© 2026 ShieldLink Phishing URL Detector. Protective Educational Sandbox.</span>
            <div className="flex gap-4">
              <span className="hover:text-slate-400 transition-colors cursor-default">Privacy Policy</span>
              <span className="hover:text-slate-400 transition-colors cursor-default">Heuristics Engine Config</span>
              <span className="hover:text-slate-400 transition-colors cursor-default">Educational Guidelines</span>
            </div>
          </div>
        </div>
      </footer>

    </div>
  );
}
