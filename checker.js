/**
 * ============================================================
 *  PassGuard — Password Strength Checker
 *  checker.js — Core Analysis Module
 * ============================================================
 *
 *  Internship-Level Cybersecurity Project
 *  Author  : [Your Name]
 *  Version : 1.0.0
 *
 *  HOW TO USE (embed in any project):
 *  ────────────────────────────────────
 *  const result = PasswordChecker.analyze("MyP@ssw0rd!");
 *  console.log(result.score);       // 0–100
 *  console.log(result.level);       // "Weak" | "Medium" | "Strong"
 *  console.log(result.suggestions); // string[]
 * ============================================================
 */

const PasswordChecker = (() => {

  // ── 1. CONSTANTS ─────────────────────────────────────────────────

  /**
   * List of the most commonly used passwords.
   * Source: NIST / HaveIBeenPwned top-100 list (subset).
   */
  const COMMON_PASSWORDS = new Set([
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "football", "monkey", "letmein", "shadow",
    "master", "dragon", "password1", "password123", "iloveyou",
    "admin", "welcome", "login", "passw0rd", "111111", "000000",
    "qwerty123", "123123", "654321", "superman", "batman", "hello",
    "sunshine", "princess", "whatever", "trustno1", "1234567890",
  ]);

  /**
   * Sequential keyboard/alphabet patterns to detect.
   * These make passwords easier to brute-force.
   */
  const SEQUENTIAL_PATTERNS = [
    "abcdefghijklmnopqrstuvwxyz",   // forward alphabet
    "zyxwvutsrqponmlkjihgfedcba",   // reverse alphabet
    "0123456789",                    // forward digits
    "9876543210",                    // reverse digits
    "qwertyuiop",                    // keyboard row 1
    "asdfghjkl",                     // keyboard row 2
    "zxcvbnm",                       // keyboard row 3
  ];

  /** Common dictionary words that weaken passwords. */
  const DICTIONARY_WORDS = new Set([
    "apple", "orange", "banana", "password", "sunshine", "dragon",
    "monkey", "master", "hello", "welcome", "login", "admin", "user",
    "test", "home", "love", "summer", "winter", "spring", "happy",
    "flower", "music", "water", "world", "black", "white", "green",
  ]);

  // ── 2. CRITERIA CHECKS ───────────────────────────────────────────

  /**
   * Run all basic and advanced checks against a password.
   * @param {string} pw - The password to check.
   * @returns {Object} - Map of check names to boolean results.
   */
  function runChecks(pw) {
    return {
      // Basic length checks
      hasMinLength    : pw.length >= 8,
      hasGoodLength   : pw.length >= 12,

      // Character variety
      hasUppercase    : /[A-Z]/.test(pw),
      hasLowercase    : /[a-z]/.test(pw),
      hasNumbers      : /[0-9]/.test(pw),
      hasSymbols      : /[^A-Za-z0-9]/.test(pw),

      // Advanced security checks
      notCommon       : !COMMON_PASSWORDS.has(pw.toLowerCase()),
      noRepeatedChars : !hasRepeatedChars(pw),
      noSequential    : !hasSequentialPattern(pw),
      noDictionaryWord: !hasDictionaryWord(pw),
    };
  }

  // ── 3. ADVANCED DETECTION HELPERS ────────────────────────────────

  /**
   * Detects 3 or more identical characters in a row (e.g. "aaa", "111").
   * @param {string} pw
   * @returns {boolean}
   */
  function hasRepeatedChars(pw) {
    return /(.)\1{2,}/.test(pw);
  }

  /**
   * Detects sequential keyboard/alphabet patterns of 3+ chars.
   * @param {string} pw
   * @returns {boolean}
   */
  function hasSequentialPattern(pw) {
    const lower = pw.toLowerCase();
    for (const seq of SEQUENTIAL_PATTERNS) {
      for (let i = 0; i <= seq.length - 3; i++) {
        if (lower.includes(seq.slice(i, i + 3))) return true;
      }
    }
    return false;
  }

  /**
   * Detects if the password contains a known dictionary word (4+ chars).
   * @param {string} pw
   * @returns {boolean}
   */
  function hasDictionaryWord(pw) {
    const lower = pw.toLowerCase();
    for (const word of DICTIONARY_WORDS) {
      if (word.length >= 4 && lower.includes(word)) return true;
    }
    return false;
  }

  // ── 4. ENTROPY CALCULATION ───────────────────────────────────────

  /**
   * Estimates password entropy in bits.
   * Formula: entropy = length × log₂(poolSize)
   *
   * A higher entropy = harder to crack.
   *   < 28 bits  → Very Weak
   *   28–35 bits → Weak
   *   36–59 bits → Reasonable
   *   60–127 bits → Strong
   *   128+ bits  → Very Strong
   *
   * @param {string} pw
   * @returns {number} entropy in bits (rounded to 2 decimals)
   */
  function calcEntropy(pw) {
    let pool = 0;
    if (/[a-z]/.test(pw))       pool += 26;  // lowercase alphabet
    if (/[A-Z]/.test(pw))       pool += 26;  // uppercase alphabet
    if (/[0-9]/.test(pw))       pool += 10;  // digits
    if (/[^A-Za-z0-9]/.test(pw)) pool += 32; // special characters

    if (pool === 0) return 0;

    // Penalise repeated or sequential patterns
    let effectiveLen = pw.length;
    if (hasRepeatedChars(pw))     effectiveLen *= 0.75;
    if (hasSequentialPattern(pw)) effectiveLen *= 0.80;

    return +(effectiveLen * Math.log2(pool)).toFixed(2);
  }

  // ── 5. SCORING SYSTEM ────────────────────────────────────────────

  /**
   * Calculate a password score from 0–100.
   *
   * Points breakdown:
   *   Length      — up to 30 pts
   *   Variety     — up to 40 pts
   *   Entropy     — up to 15 pts
   *   Penalties   — up to -40 pts for bad patterns
   *
   * @param {string} pw
   * @param {Object} checks
   * @param {number} entropy
   * @returns {number} 0–100
   */
  function calcScore(pw, checks, entropy) {
    let score = 0;

    // ① Length bonus
    if (pw.length >= 8)  score += 10;
    if (pw.length >= 12) score += 10;
    if (pw.length >= 16) score += 10;

    // ② Character variety bonus
    if (checks.hasUppercase) score += 10;
    if (checks.hasLowercase) score += 10;
    if (checks.hasNumbers)   score += 10;
    if (checks.hasSymbols)   score += 10;

    // ③ Entropy bonus
    if (entropy >= 40)  score += 5;
    if (entropy >= 60)  score += 5;
    if (entropy >= 80)  score += 5;

    // ④ Penalties for bad patterns
    if (!checks.notCommon)       score -= 40;  // common password → instant crack
    if (!checks.noRepeatedChars) score -= 15;  // repeated chars → easy to guess
    if (!checks.noSequential)    score -= 15;  // sequential pattern → dictionary attack
    if (!checks.noDictionaryWord) score -= 10; // dictionary word → vulnerable

    // Clamp to 0–100
    return Math.max(0, Math.min(100, score));
  }

  /**
   * Classify the score into a human-readable strength level.
   * @param {number} score
   * @returns {"Weak"|"Medium"|"Strong"}
   */
  function classifyLevel(score) {
    if (score >= 70) return "Strong";
    if (score >= 40) return "Medium";
    return "Weak";
  }

  // ── 6. SUGGESTION ENGINE ─────────────────────────────────────────

  /**
   * Build a list of actionable improvement suggestions.
   * @param {Object} checks
   * @param {string} pw
   * @returns {string[]}
   */
  function buildSuggestions(checks, pw) {
    const tips = [];

    if (!checks.hasMinLength)
      tips.push("🔢 Use at least 8 characters — longer is always better.");

    if (checks.hasMinLength && !checks.hasGoodLength)
      tips.push("📏 Aim for 12+ characters for significantly stronger security.");

    if (!checks.hasUppercase)
      tips.push("🔠 Add uppercase letters (A–Z) to increase complexity.");

    if (!checks.hasLowercase)
      tips.push("🔡 Include lowercase letters (a–z).");

    if (!checks.hasNumbers)
      tips.push("🔢 Mix in numbers (0–9) to expand the character pool.");

    if (!checks.hasSymbols)
      tips.push("✨ Add special characters like !@#$%^&* for maximum strength.");

    if (!checks.notCommon)
      tips.push("🚫 This is a commonly used password — change it immediately.");

    if (!checks.noRepeatedChars)
      tips.push("🔁 Avoid repeating the same character multiple times (e.g. 'aaa').");

    if (!checks.noSequential)
      tips.push("📉 Remove sequential patterns like '123', 'abc', or 'qwerty'.");

    if (!checks.noDictionaryWord)
      tips.push("📖 Avoid dictionary words — try a random passphrase instead.");

    if (tips.length === 0)
      tips.push("✅ Excellent! Your password meets all recommended security standards.");

    return tips;
  }

  // ── 7. CRACK TIME ESTIMATE ───────────────────────────────────────

  /**
   * Estimate time to crack based on entropy.
   * Assumes a fast attacker (100 billion guesses/sec — modern GPU cluster).
   * @param {number} entropy - bits
   * @returns {string}
   */
  function estimateCrackTime(entropy) {
    const guessesPerSec = 1e11;
    const avgGuesses    = Math.pow(2, entropy) / 2;
    const seconds       = avgGuesses / guessesPerSec;

    if (seconds < 1)            return "Instant";
    if (seconds < 60)           return `~${Math.round(seconds)} seconds`;
    if (seconds < 3_600)        return `~${Math.round(seconds / 60)} minutes`;
    if (seconds < 86_400)       return `~${Math.round(seconds / 3_600)} hours`;
    if (seconds < 2_592_000)    return `~${Math.round(seconds / 86_400)} days`;
    if (seconds < 31_536_000)   return `~${Math.round(seconds / 2_592_000)} months`;
    if (seconds < 3_153_600_000) return `~${Math.round(seconds / 31_536_000)} years`;
    return "Centuries 🔒";
  }

  // ── 8. PASSWORD GENERATOR ────────────────────────────────────────

  /**
   * Generate a cryptographically secure random password.
   * Uses the Web Crypto API (window.crypto) — not Math.random().
   *
   * @param {Object} opts
   * @param {number}  opts.length    - Password length (default: 16)
   * @param {boolean} opts.uppercase - Include A–Z
   * @param {boolean} opts.lowercase - Include a–z
   * @param {boolean} opts.numbers   - Include 0–9
   * @param {boolean} opts.symbols   - Include special chars
   * @returns {string}
   */
  function generate({ length = 16, uppercase = true, lowercase = true, numbers = true, symbols = true } = {}) {
    const pools = {
      uppercase : "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      lowercase : "abcdefghijklmnopqrstuvwxyz",
      numbers   : "0123456789",
      symbols   : "!@#$%^&*()_+-=[]{}|;:,.<>?",
    };

    let charset = "";
    const required = [];

    // Build charset and guarantee at least 1 char from each enabled pool
    if (uppercase) { charset += pools.uppercase; required.push(_randomChar(pools.uppercase)); }
    if (lowercase) { charset += pools.lowercase; required.push(_randomChar(pools.lowercase)); }
    if (numbers)   { charset += pools.numbers;   required.push(_randomChar(pools.numbers));   }
    if (symbols)   { charset += pools.symbols;   required.push(_randomChar(pools.symbols));   }

    if (!charset) charset = pools.lowercase + pools.numbers;

    // Fill remaining length with random chars from full charset
    const remaining = Array.from(
      { length: Math.max(0, length - required.length) },
      () => _randomChar(charset)
    );

    // Shuffle to avoid predictable positions for required chars
    return _shuffle([...required, ...remaining]).join("");
  }

  /** Pick a random character from a string using crypto.getRandomValues */
  function _randomChar(str) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return str[buf[0] % str.length];
  }

  /** Fisher-Yates shuffle using crypto.getRandomValues */
  function _shuffle(arr) {
    const out = [...arr];
    for (let i = out.length - 1; i > 0; i--) {
      const buf = new Uint32Array(1);
      crypto.getRandomValues(buf);
      const j = buf[0] % (i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
  }

  // ── 9. PUBLIC API ────────────────────────────────────────────────

  /**
   * Main analysis function — call this from anywhere.
   *
   * @param {string} password
   * @returns {{
   *   password   : string,
   *   score      : number,       // 0–100
   *   level      : string,       // "Weak" | "Medium" | "Strong"
   *   entropy    : number,       // bits
   *   crackTime  : string,       // human-readable
   *   checks     : Object,       // individual criterion results
   *   suggestions: string[]      // improvement tips
   * }}
   */
  function analyze(password) {
    if (!password || typeof password !== "string") {
      return { password: "", score: 0, level: "Weak", entropy: 0, crackTime: "Instant", checks: {}, suggestions: [] };
    }

    const checks     = runChecks(password);
    const entropy    = calcEntropy(password);
    const score      = calcScore(password, checks, entropy);
    const level      = classifyLevel(score);
    const crackTime  = estimateCrackTime(entropy);
    const suggestions = buildSuggestions(checks, password);

    return { password, score, level, entropy, crackTime, checks, suggestions };
  }

  // Expose public methods
  return { analyze, generate };

})(); // End of IIFE module

// ── CommonJS / ESM compatibility ─────────────────────────────────
if (typeof module !== "undefined" && module.exports) {
  module.exports = PasswordChecker;
}
