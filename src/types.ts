/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export enum ScanStatus {
  SAFE = "SAFE",
  SUSPICIOUS = "SUSPICIOUS",
  MALICIOUS = "MALICIOUS",
}

export interface HeuristicDetail {
  label: string;
  value: string | number | boolean;
  status: "safe" | "warning" | "danger" | "neutral";
  description: string;
}

export interface ScanResult {
  url: string;
  status: ScanStatus;
  score: number;
  reasons: string[];
  advice: string[];
  heuristics: {
    hasHttps: boolean;
    isIpAddress: boolean;
    isShortener: boolean;
    suspiciousKeywordsFound: string[];
    subdomainCount: number;
    hyphenCount: number;
    brandImpersonationDetected: boolean;
    domainEntropy: number;
  };
  details: HeuristicDetail[];
  aiAnalysisUsed: boolean;
  analysisTimestamp: string;
  threatType?: string;
  targetBrand?: string;
}

export interface RecentScan {
  url: string;
  status: ScanStatus;
  score: number;
  timestamp: string;
}
