/**
 * 패스워드 엔트로피 분석 및 브루트포스 시뮬레이터
 * Web Crypto API (SHA-256) 기반 실시간 해시, 엔트로피 계산, 4자리 PIN 무차별 대입 시연
 */

const textEncoder = new TextEncoder();

// ==========================================
// 1. Web Crypto API Helpers
// ==========================================

function isWebCryptoAvailable() {
  return Boolean(window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === "function");
}

async function computeSha256Bytes(text) {
  const data = textEncoder.encode(text);
  const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(hashBuffer);
}

function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function countDiffBits(prevBytes, currBytes) {
  if (!prevBytes || !currBytes || prevBytes.length !== currBytes.length) return null;
  let diff = 0;
  for (let i = 0; i < prevBytes.length; i += 1) {
    let xor = prevBytes[i] ^ currBytes[i];
    while (xor !== 0) {
      diff += xor & 1;
      xor >>>= 1;
    }
  }
  return diff;
}

// ==========================================
// 2. Password Entropy & Crack Time Engine
// ==========================================

function analyzeCharacterPool(password) {
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  let hasUnicode = false;

  for (const ch of password) {
    const code = ch.codePointAt(0);
    if (code >= 97 && code <= 122) {
      hasLower = true;
    } else if (code >= 65 && code <= 90) {
      hasUpper = true;
    } else if (code >= 48 && code <= 57) {
      hasDigit = true;
    } else if (code >= 32 && code <= 126) {
      hasSymbol = true;
    } else {
      hasUnicode = true;
    }
  }

  let poolSize = 0;
  const activeLabels = [];
  if (hasLower) {
    poolSize += 26;
    activeLabels.push("소문자(26)");
  }
  if (hasUpper) {
    poolSize += 26;
    activeLabels.push("대문자(26)");
  }
  if (hasDigit) {
    poolSize += 10;
    activeLabels.push("숫자(10)");
  }
  if (hasSymbol) {
    poolSize += 32;
    activeLabels.push("특수문자(32)");
  }
  if (hasUnicode) {
    // 한글/확장 유니코드 문자 포함 시 보수적으로 확장 풀 반영
    poolSize += 11172;
    activeLabels.push("유니코드/한글(+11,172)");
  }

  return {
    poolSize,
    activeLabels,
    sets: { lower: hasLower, upper: hasUpper, digit: hasDigit, symbol: hasSymbol, unicode: hasUnicode }
  };
}

function detectWeakPatterns(password) {
  if (!password) return null;
  const warnings = [];
  const lower = password.toLowerCase();

  const commonList = new Set([
    "1234", "123456", "12345678", "123456789", "0000", "password", "qwerty",
    "abc123", "admin", "letmein", "welcome", "iloveyou", "passw0rd", "p@ssw0rd!"
  ]);

  if (commonList.has(lower)) {
    warnings.push("자주 유출되는 대표 취약 비밀번호 목록에 포함되어 사전 공격(Dictionary Attack)으로 즉시 노출될 수 있습니다.");
  }
  if (/^(.)\1+$/.test(password)) {
    warnings.push("동일한 문자가 반복되어 실제 탐색 공간이 극도로 좁습니다.");
  }
  if (password.length > 0 && password.length < 8) {
    warnings.push("길이가 8자 미만으로 오프라인 무차별 대입 공격에 매우 취약합니다.");
  }
  if (/^\d+$/.test(password) && password.length <= 6) {
    warnings.push("짧은 숫자 전용 비밀번호는 GPU 연산 환경에서 1초 이내에 전수 탐색됩니다.");
  }

  return warnings.length > 0 ? warnings[0] : null;
}

function formatCombinations(poolSize, length) {
  if (length === 0 || poolSize === 0) {
    return { exactText: "0", sciText: "탐색 공간 없음", log10Total: 0 };
  }

  const log10Total = length * Math.log10(poolSize);

  // 10^15 이하는 BigInt로 정확한 정수 표기
  if (log10Total <= 15) {
    const exact = BigInt(poolSize) ** BigInt(length);
    const exactFormatted = exact.toLocaleString("en-US");
    return {
      exactText: exactFormatted,
      sciText: `${poolSize}^${length}`,
      log10Total
    };
  }

  const exp = Math.floor(log10Total);
  const mantissa = Math.pow(10, log10Total - exp);
  return {
    exactText: `${mantissa.toFixed(2)} × 10^${exp}`,
    sciText: `약 10^${exp} 가지 (${poolSize}^${length})`,
    log10Total
  };
}

/**
 * log10(combinations)와 초당 대입 횟수(guessesPerSec)로 평균(N/2) 예상 시간 포맷
 */
function formatCrackDuration(log10Total, guessesPerSec) {
  if (log10Total <= 0) return { text: "-", tier: "none" };

  // 평균 탐색 횟수 = N / 2
  const log10AvgSeconds = log10Total - Math.log10(2) - Math.log10(guessesPerSec);

  if (log10AvgSeconds < -3) {
    return { text: "즉시 (< 1ms)", tier: "instant" };
  }

  if (log10AvgSeconds < 9) {
    const seconds = Math.pow(10, log10AvgSeconds);
    if (seconds < 1) {
      return { text: `${(seconds * 1000).toFixed(1)} ms`, tier: "instant" };
    }
    if (seconds < 60) {
      return { text: `${seconds.toFixed(2)}초`, tier: "instant" };
    }
    const minutes = seconds / 60;
    if (minutes < 60) {
      return { text: `${minutes.toFixed(1)}분`, tier: "short" };
    }
    const hours = minutes / 60;
    if (hours < 24) {
      return { text: `${hours.toFixed(1)}시간`, tier: "short" };
    }
    const days = hours / 24;
    if (days < 365.25) {
      return { text: `${days.toFixed(1)}일`, tier: "short" };
    }
    const years = days / 365.25;
    return { text: `${years.toFixed(1)}년`, tier: years >= 100 ? "safe" : "short" };
  }

  // 매우 큰 연 단위 처리
  const log10Years = log10AvgSeconds - Math.log10(31557600);
  if (log10Years < 4) {
    return { text: `${Math.round(Math.pow(10, log10Years)).toLocaleString("en-US")}년`, tier: "safe" };
  }
  if (log10Years < 8) {
    const manYears = Math.pow(10, log10Years - 4);
    return { text: `약 ${manYears.toFixed(1)}만 년`, tier: "safe" };
  }
  if (log10Years < 12) {
    const eokYears = Math.pow(10, log10Years - 8);
    return { text: `약 ${eokYears.toFixed(1)}억 년`, tier: "safe" };
  }

  const exp = Math.floor(log10Years);
  const mantissa = Math.pow(10, log10Years - exp);
  return { text: `${mantissa.toFixed(2)} × 10^${exp}년`, tier: "safe" };
}

function evaluateStrengthGrade(entropyBits) {
  if (entropyBits <= 0) {
    return { level: "none", label: "대기 중", desc: "비밀번호를 입력하면 실시간으로 정보 엔트로피와 취약점을 분석합니다.", pct: 0, color: "#556581" };
  }
  if (entropyBits < 28) {
    return { level: "critical", label: "매우 취약", desc: "즉시 해독 가능: 무차별 대입 공격에 사실상 무방비 상태입니다.", pct: Math.max(8, (entropyBits / 128) * 100), color: "#ff3366" };
  }
  if (entropyBits < 45) {
    return { level: "weak", label: "취약", desc: "고성능 GPU 환경에서 단시간 내 크래킹될 수 있는 수준입니다.", pct: (entropyBits / 128) * 100, color: "#ff7b00" };
  }
  if (entropyBits < 65) {
    return { level: "moderate", label: "보통", desc: "일반적인 용도엔 무난하나, 오프라인 해시 유출 시 장기 공격에 노출됩니다.", pct: (entropyBits / 128) * 100, color: "#ffb703" };
  }
  if (entropyBits < 90) {
    return { level: "strong", label: "강함", desc: "현재 컴퓨팅 자원으로는 현실적인 시간 내 크래킹이 어렵습니다.", pct: (entropyBits / 128) * 100, color: "#00f5d4" };
  }
  return { level: "fortress", label: "매우 강함 (최상)", desc: "초고엔트로피: 분산 클러스터로도 사실상 해독이 불가능한 수준입니다.", pct: Math.min(100, (entropyBits / 128) * 100), color: "#00ff88" };
}

// ==========================================
// 3. DOM Elements & Analyzer State
// ==========================================

const cryptoLed = document.getElementById("cryptoLed");
const cryptoStatusText = document.getElementById("cryptoStatusText");

const passwordInput = document.getElementById("passwordInput");
const toggleMaskBtn = document.getElementById("toggleMaskBtn");
const maskBtnText = document.getElementById("maskBtnText");
const generatePassBtn = document.getElementById("generatePassBtn");
const clearPassBtn = document.getElementById("clearPassBtn");
const charCountLabel = document.getElementById("charCountLabel");
const gradeBadge = document.getElementById("gradeBadge");
const strengthBarFill = document.getElementById("strengthBarFill");
const strengthDesc = document.getElementById("strengthDesc");
const entropyBitsBig = document.getElementById("entropyBitsBig");

const metricEntropy = document.getElementById("metricEntropy");
const metricEntropyFormula = document.getElementById("metricEntropyFormula");
const metricPoolSize = document.getElementById("metricPoolSize");
const metricPoolDetail = document.getElementById("metricPoolDetail");
const metricCombinations = document.getElementById("metricCombinations");
const metricCombinationsSci = document.getElementById("metricCombinationsSci");

const charsetPills = document.querySelectorAll(".charset-pill");
const patternAlert = document.getElementById("patternAlert");
const patternAlertText = document.getElementById("patternAlertText");

const sha256Output = document.getElementById("sha256Output");
const avalancheBadge = document.getElementById("avalancheBadge");
const copyHashBtn = document.getElementById("copyHashBtn");
const hashBytesBar = document.getElementById("hashBytesBar");

const timeOnline = document.getElementById("timeOnline");
const timeCpu = document.getElementById("timeCpu");
const timeGpu = document.getElementById("timeGpu");
const timeCluster = document.getElementById("timeCluster");

let prevPasswordHashBytes = null;
let currentHashHex = "";
let analysisSeq = 0;

// 32-byte visual bar initialization
function initHashByteBar() {
  hashBytesBar.innerHTML = "";
  for (let i = 0; i < 32; i += 1) {
    const cell = document.createElement("span");
    cell.className = "byte-cell";
    hashBytesBar.appendChild(cell);
  }
}

function renderHashByteBar(bytes) {
  const cells = hashBytesBar.children;
  for (let i = 0; i < cells.length; i += 1) {
    if (!bytes) {
      cells[i].style.backgroundColor = "rgba(255, 255, 255, 0.06)";
    } else {
      const val = bytes[i];
      // Map byte 0..255 to cyan/green intensity
      const hue = 155 + Math.round((val / 255) * 35);
      const light = 25 + Math.round((val / 255) * 45);
      cells[i].style.backgroundColor = `hsl(${hue}, 95%, ${light}%)`;
    }
  }
}

function applyCrackDuration(el, result) {
  el.textContent = result.text;
  el.classList.remove("instant", "short", "safe");
  if (result.tier !== "none") {
    el.classList.add(result.tier);
  }
}

async function updatePasswordAnalysis() {
  const seq = ++analysisSeq;
  const password = passwordInput.value;
  const chars = Array.from(password);
  const length = chars.length;
  const byteLength = textEncoder.encode(password).length;

  charCountLabel.textContent = `${length}자 / ${byteLength} bytes (UTF-8)`;

  const { poolSize, activeLabels, sets } = analyzeCharacterPool(password);
  const entropyBits = length > 0 && poolSize > 0 ? length * Math.log2(poolSize) : 0;
  const comb = formatCombinations(poolSize, length);
  const grade = evaluateStrengthGrade(entropyBits);

  // Update Grade & Bar
  gradeBadge.textContent = grade.label;
  gradeBadge.dataset.level = grade.level;
  strengthBarFill.style.width = `${grade.pct.toFixed(1)}%`;
  strengthBarFill.style.backgroundColor = grade.color;
  strengthBarFill.style.boxShadow = grade.pct > 0 ? `0 0 12px ${grade.color}88` : "none";
  strengthDesc.textContent = grade.desc;
  entropyBitsBig.textContent = `${entropyBits.toFixed(2)} bits`;

  // Update Metric Cards
  metricEntropy.textContent = `${entropyBits.toFixed(2)} bits`;
  metricEntropyFormula.textContent = `L=${length}, R=${poolSize}`;
  metricPoolSize.textContent = poolSize.toString();
  metricPoolDetail.textContent = activeLabels.length > 0 ? activeLabels.join(" + ") : "감지된 문자군 없음";
  metricCombinations.textContent = comb.exactText;
  metricCombinationsSci.textContent = comb.sciText;

  // Update Charset Badges
  charsetPills.forEach((pill) => {
    const key = pill.dataset.set;
    pill.classList.toggle("active", Boolean(sets[key]));
  });

  // Update Pattern Warning
  const warning = detectWeakPatterns(password);
  if (warning) {
    patternAlertText.textContent = warning;
    patternAlert.hidden = false;
  } else {
    patternAlert.hidden = true;
  }

  // Update Crack Time Scenarios
  applyCrackDuration(timeOnline, formatCrackDuration(comb.log10Total, 100));
  applyCrackDuration(timeCpu, formatCrackDuration(comb.log10Total, 1e7));
  applyCrackDuration(timeGpu, formatCrackDuration(comb.log10Total, 1e11));
  applyCrackDuration(timeCluster, formatCrackDuration(comb.log10Total, 1e13));

  // Real-time SHA-256 via Web Crypto API
  if (length === 0) {
    currentHashHex = "";
    prevPasswordHashBytes = null;
    sha256Output.textContent = "입력을 기다리는 중...";
    avalancheBadge.textContent = "눈사태 효과: 대기 중";
    copyHashBtn.disabled = true;
    renderHashByteBar(null);
    return;
  }

  try {
    const bytes = await computeSha256Bytes(password);
    if (seq !== analysisSeq) return; // Stale async guard

    const hex = bytesToHex(bytes);
    currentHashHex = hex;
    sha256Output.textContent = hex;
    sha256Output.classList.remove("flash");
    void sha256Output.offsetWidth;
    sha256Output.classList.add("flash");
    copyHashBtn.disabled = false;
    renderHashByteBar(bytes);

    if (prevPasswordHashBytes) {
      const diffBits = countDiffBits(prevPasswordHashBytes, bytes);
      const pct = ((diffBits / 256) * 100).toFixed(1);
      avalancheBadge.textContent = `직전 입력 대비 비트 반전: ${diffBits}/256 (${pct}%)`;
    } else {
      avalancheBadge.textContent = "256-bit (64자리 16진수)";
    }
    prevPasswordHashBytes = bytes;
  } catch (err) {
    sha256Output.textContent = `SHA-256 계산 오류: ${err.message}`;
    copyHashBtn.disabled = true;
  }
}

function generateStrongPassword(length = 16) {
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digits = "23456789";
  const symbols = "!@#$%^&*()-_=+[]{}?";
  const all = lower + upper + digits + symbols;

  const rnd = new Uint32Array(length);
  window.crypto.getRandomValues(rnd);

  const chars = [
    lower[rnd[0] % lower.length],
    upper[rnd[1] % upper.length],
    digits[rnd[2] % digits.length],
    symbols[rnd[3] % symbols.length]
  ];

  for (let i = 4; i < length; i += 1) {
    chars.push(all[rnd[i] % all.length]);
  }

  // Fisher-Yates shuffle using Web Crypto RNG
  const shuffleRnd = new Uint32Array(length);
  window.crypto.getRandomValues(shuffleRnd);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = shuffleRnd[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

// ==========================================
// 4. Module 2: 4-Digit PIN Brute-Force Simulator
// ==========================================

const pinInput = document.getElementById("pinInput");
const randomPinBtn = document.getElementById("randomPinBtn");
const pinError = document.getElementById("pinError");
const targetPinHashEl = document.getElementById("targetPinHash");
const simStateBadge = document.getElementById("simStateBadge");

const speedBtns = document.querySelectorAll(".speed-btn");
const startSimBtn = document.getElementById("startSimBtn");
const pauseSimBtn = document.getElementById("pauseSimBtn");
const resetSimBtn = document.getElementById("resetSimBtn");

const crackingStage = document.getElementById("crackingStage");
const odometerDigits = document.getElementById("odometerDigits");
const candidateHashDisplay = document.getElementById("candidateHashDisplay");
const attemptCountDisplay = document.getElementById("attemptCountDisplay");
const progressPercentDisplay = document.getElementById("progressPercentDisplay");
const simProgressFill = document.getElementById("simProgressFill");

const teleAttempts = document.getElementById("teleAttempts");
const teleElapsed = document.getElementById("teleElapsed");
const teleRate = document.getElementById("teleRate");

const crackResultBanner = document.getElementById("crackResultBanner");
const crackedPinValue = document.getElementById("crackedPinValue");
const crackedSummaryText = document.getElementById("crackedSummaryText");
const crackedHashMatch = document.getElementById("crackedHashMatch");
const terminalLog = document.getElementById("terminalLog");

const SPEED_CONFIG = {
  slow: { batchSize: 3, label: "관찰 모드" },        // ~180/s at 60fps
  fast: { batchSize: 55, label: "고속 시연" },       // ~3,300/s at 60fps
  max: { batchSize: 350, label: "MAX 전수조사" }     // Web Crypto 최대 속도
};

const simState = {
  status: "idle", // idle | running | paused | cracked
  speed: "fast",
  targetPin: "7392",
  targetHashHex: "",
  currentCandidate: 0,
  attempts: 0,
  elapsedMs: 0,
  lastFrameTs: 0,
  rafId: null,
  runToken: 0,
  lastLogMilestone: -1
};

function appendLog(message, type = "info") {
  const line = document.createElement("div");
  line.className = `log-line ${type}`;
  line.textContent = message;
  terminalLog.appendChild(line);

  // Trim old logs for performance
  while (terminalLog.children.length > 80) {
    terminalLog.removeChild(terminalLog.firstChild);
  }
  terminalLog.scrollTop = terminalLog.scrollHeight;
}

function updateOdometer(pinStr) {
  const boxes = odometerDigits.children;
  for (let i = 0; i < 4; i += 1) {
    boxes[i].textContent = pinStr[i] || "0";
  }
}

function setSimUiState(newStatus) {
  simState.status = newStatus;
  simStateBadge.dataset.state = newStatus;
  crackingStage.classList.remove("active", "cracked");

  if (newStatus === "idle") {
    simStateBadge.textContent = "IDLE";
    startSimBtn.disabled = false;
    startSimBtn.textContent = "▶ 브루트포스 시작";
    pauseSimBtn.disabled = true;
    pauseSimBtn.textContent = "⏸ 일시정지";
    pinInput.disabled = false;
  } else if (newStatus === "running") {
    simStateBadge.textContent = "ATTACKING...";
    crackingStage.classList.add("active");
    startSimBtn.disabled = true;
    pauseSimBtn.disabled = false;
    pauseSimBtn.textContent = "⏸ 일시정지";
    pinInput.disabled = true;
  } else if (newStatus === "paused") {
    simStateBadge.textContent = "PAUSED";
    startSimBtn.disabled = false;
    startSimBtn.textContent = "▶ 재개";
    pauseSimBtn.disabled = true;
    pinInput.disabled = false;
  } else if (newStatus === "cracked") {
    simStateBadge.textContent = "CRACKED";
    crackingStage.classList.add("cracked");
    startSimBtn.disabled = false;
    startSimBtn.textContent = "▶ 다시 시연";
    pauseSimBtn.disabled = true;
    pinInput.disabled = false;
  }
}

async function refreshTargetPinHash() {
  const raw = pinInput.value.trim();
  const valid = /^\d{4}$/.test(raw);
  pinError.hidden = valid;

  if (!valid) {
    targetPinHashEl.textContent = "유효한 4자리 숫자를 입력하세요 (0000~9999)";
    startSimBtn.disabled = true;
    return false;
  }

  simState.targetPin = raw;
  try {
    const bytes = await computeSha256Bytes(raw);
    simState.targetHashHex = bytesToHex(bytes);
    targetPinHashEl.textContent = simState.targetHashHex;
    if (simState.status !== "running") {
      startSimBtn.disabled = false;
    }
    return true;
  } catch (err) {
    targetPinHashEl.textContent = `해시 생성 실패: ${err.message}`;
    return false;
  }
}

function resetSimulator(logReset = true) {
  simState.runToken += 1;
  if (simState.rafId !== null) {
    cancelAnimationFrame(simState.rafId);
    simState.rafId = null;
  }
  simState.currentCandidate = 0;
  simState.attempts = 0;
  simState.elapsedMs = 0;
  simState.lastLogMilestone = -1;

  updateOdometer("0000");
  candidateHashDisplay.textContent = "----------------------------------------------------------------";
  attemptCountDisplay.textContent = "0";
  progressPercentDisplay.textContent = "0.00%";
  simProgressFill.style.width = "0%";
  teleAttempts.textContent = "0 회";
  teleElapsed.textContent = "0.000 초";
  teleRate.textContent = "0 H/s";
  crackResultBanner.hidden = true;

  setSimUiState("idle");

  if (logReset) {
    terminalLog.innerHTML = "";
    appendLog(`[SYSTEM] 타겟 PIN 해시 고정 완료. 0000 ~ 9999 전수 대입 대기 중.`, "muted");
  }
}

async function runBruteForceFrame(token) {
  if (token !== simState.runToken || simState.status !== "running") return;

  const batchSize = SPEED_CONFIG[simState.speed].batchSize;
  const startIdx = simState.currentCandidate;
  const endIdx = Math.min(9999, startIdx + batchSize - 1);

  if (startIdx > 9999) {
    setSimUiState("idle");
    return;
  }

  // Build candidate strings and hash ALL of them in parallel with Web Crypto SHA-256
  const candidates = [];
  const hashPromises = [];
  for (let i = startIdx; i <= endIdx; i += 1) {
    const pinStr = i.toString().padStart(4, "0");
    candidates.push(pinStr);
    hashPromises.push(computeSha256Bytes(pinStr));
  }

  const batchBytesList = await Promise.all(hashPromises);
  if (token !== simState.runToken || simState.status !== "running") return;

  const now = performance.now();
  if (simState.lastFrameTs > 0) {
    simState.elapsedMs += now - simState.lastFrameTs;
  }
  simState.lastFrameTs = now;

  let matchedIndex = -1;
  let lastCandidateStr = candidates[candidates.length - 1];
  let lastHashHex = "";

  for (let idx = 0; idx < candidates.length; idx += 1) {
    const hex = bytesToHex(batchBytesList[idx]);
    simState.attempts += 1;
    lastCandidateStr = candidates[idx];
    lastHashHex = hex;

    if (hex === simState.targetHashHex) {
      matchedIndex = idx;
      break;
    }
  }

  // Update live UI counter & telemetry
  updateOdometer(lastCandidateStr);
  candidateHashDisplay.textContent = lastHashHex;

  const pct = (simState.attempts / 10000) * 100;
  attemptCountDisplay.textContent = simState.attempts.toLocaleString("en-US");
  progressPercentDisplay.textContent = `${pct.toFixed(2)}%`;
  simProgressFill.style.width = `${pct.toFixed(2)}%`;

  const elapsedSec = Math.max(simState.elapsedMs / 1000, 0.001);
  const rate = Math.round(simState.attempts / elapsedSec);

  teleAttempts.textContent = `${simState.attempts.toLocaleString("en-US")} 회`;
  teleElapsed.textContent = `${elapsedSec.toFixed(3)} 초`;
  teleRate.textContent = `${rate.toLocaleString("en-US")} H/s`;

  // Periodic milestone logging every 1,000 attempts
  const milestone = Math.floor(simState.attempts / 1000);
  if (milestone > simState.lastLogMilestone && matchedIndex === -1 && milestone > 0) {
    simState.lastLogMilestone = milestone;
    appendLog(`[SCAN] ~${lastCandidateStr} 탐색 중... (${simState.attempts.toLocaleString("en-US")}/10,000, ${rate.toLocaleString("en-US")} H/s)`, "info");
  }

  if (matchedIndex !== -1) {
    const foundPin = candidates[matchedIndex];
    simState.currentCandidate = startIdx + matchedIndex;
    setSimUiState("cracked");

    crackedPinValue.textContent = foundPin;
    crackedSummaryText.textContent = `총 ${simState.attempts.toLocaleString("en-US")}회 시도 만에 ${elapsedSec.toFixed(3)}초(${rate.toLocaleString("en-US")} H/s)로 해독 성공!`;
    crackedHashMatch.textContent = `MATCHED SHA-256: ${lastHashHex}`;
    crackResultBanner.hidden = false;

    appendLog(`[CRACKED!] PIN "${foundPin}" 일치 발견! (시도: ${simState.attempts.toLocaleString("en-US")}회, 소요: ${elapsedSec.toFixed(3)}초)`, "success");
    return;
  }

  simState.currentCandidate = endIdx + 1;

  if (simState.currentCandidate <= 9999) {
    simState.rafId = requestAnimationFrame(() => runBruteForceFrame(token));
  } else {
    appendLog(`[DONE] 0000~9999 전체 탐색 완료.`, "warn");
    setSimUiState("idle");
  }
}

async function startOrResumeSimulator() {
  if (!isWebCryptoAvailable()) {
    appendLog("[ERROR] 현재 환경에서 Web Crypto API(crypto.subtle)를 사용할 수 없습니다.", "warn");
    return;
  }

  if (simState.status === "cracked") {
    resetSimulator(false);
  }

  const ok = await refreshTargetPinHash();
  if (!ok) return;

  if (simState.status === "idle") {
    terminalLog.innerHTML = "";
    appendLog(`[ATTACK] 타겟 해시: ${simState.targetHashHex.slice(0, 24)}...`, "warn");
    appendLog(`[ATTACK] 모드: ${SPEED_CONFIG[simState.speed].label} — 0000부터 SHA-256 무차별 대입 시작`, "info");
  } else if (simState.status === "paused") {
    appendLog(`[RESUME] ${simState.currentCandidate.toString().padStart(4, "0")}부터 탐색 재개`, "info");
  }

  simState.runToken += 1;
  simState.lastFrameTs = performance.now();
  setSimUiState("running");
  const token = simState.runToken;
  simState.rafId = requestAnimationFrame(() => runBruteForceFrame(token));
}

function pauseSimulator() {
  if (simState.status !== "running") return;
  simState.runToken += 1;
  if (simState.rafId !== null) {
    cancelAnimationFrame(simState.rafId);
    simState.rafId = null;
  }
  setSimUiState("paused");
  appendLog(`[PAUSE] ${simState.currentCandidate.toString().padStart(4, "0")} 직전에서 일시정지됨`, "warn");
}

// ==========================================
// 5. Event Bindings & Init
// ==========================================

passwordInput.addEventListener("input", updatePasswordAnalysis);

toggleMaskBtn.addEventListener("click", () => {
  const isPassword = passwordInput.type === "password";
  passwordInput.type = isPassword ? "text" : "password";
  maskBtnText.textContent = isPassword ? "MASK" : "SHOW";
});

generatePassBtn.addEventListener("click", () => {
  passwordInput.value = generateStrongPassword(16);
  updatePasswordAnalysis();
});

clearPassBtn.addEventListener("click", () => {
  passwordInput.value = "";
  updatePasswordAnalysis();
  passwordInput.focus();
});

document.querySelectorAll(".preset-chip[data-pass]").forEach((btn) => {
  btn.addEventListener("click", () => {
    passwordInput.value = btn.dataset.pass;
    updatePasswordAnalysis();
  });
});

copyHashBtn.addEventListener("click", async () => {
  if (!currentHashHex) return;
  try {
    await navigator.clipboard.writeText(currentHashHex);
    const oldText = copyHashBtn.textContent;
    copyHashBtn.textContent = "복사됨!";
    setTimeout(() => {
      copyHashBtn.textContent = oldText;
    }, 1200);
  } catch {
    copyHashBtn.textContent = "복사 실패";
  }
});

// Simulator bindings
pinInput.addEventListener("input", () => {
  pinInput.value = pinInput.value.replace(/\D/g, "").slice(0, 4);
  if (simState.status !== "idle") {
    resetSimulator(false);
  }
  refreshTargetPinHash();
});

randomPinBtn.addEventListener("click", () => {
  const arr = new Uint32Array(1);
  window.crypto.getRandomValues(arr);
  pinInput.value = (arr[0] % 10000).toString().padStart(4, "0");
  resetSimulator(true);
  refreshTargetPinHash();
});

document.querySelectorAll(".pin-preset").forEach((btn) => {
  btn.addEventListener("click", () => {
    pinInput.value = btn.dataset.pin;
    resetSimulator(true);
    refreshTargetPinHash();
  });
});

speedBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    speedBtns.forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    simState.speed = btn.dataset.speed;
  });
});

startSimBtn.addEventListener("click", startOrResumeSimulator);
pauseSimBtn.addEventListener("click", pauseSimulator);
resetSimBtn.addEventListener("click", () => resetSimulator(true));

// Bootstrap
(async function init() {
  initHashByteBar();

  if (isWebCryptoAvailable()) {
    cryptoLed.classList.add("active");
    cryptoStatusText.textContent = "WEB CRYPTO API: ACTIVE";
  } else {
    cryptoLed.classList.remove("active");
    cryptoLed.classList.add("error");
    cryptoStatusText.textContent = "WEB CRYPTO API: UNAVAILABLE (USE HTTPS/LOCALHOST)";
  }

  // Initial demo value
  passwordInput.value = "P@ssw0rd!";
  await updatePasswordAnalysis();
  await refreshTargetPinHash();
})();
