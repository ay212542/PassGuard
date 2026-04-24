# 🔐 PassGuard — Advanced Password Strength Analyzer

PassGuard is a professional-grade, real-time password strength checker designed for cybersecurity awareness. It evaluates passwords using multiple security metrics, including Shannon entropy, dictionary checks, and pattern detection, providing users with actionable feedback to create uncrackable credentials.

![PassGuard Preview](https://raw.githubusercontent.com/username/repository/main/preview.png) *(Note: Replace with your actual GitHub image link later)*

## 🚀 Features

- **Real-Time Analysis**: Instant security feedback as you type.
- **Visual Strength Meter**: Dynamic color-coded bar (Red → Amber → Green).
- **Entropy Calculation**: Measures password randomness in bits.
- **Crack Time Estimation**: Predicts how long it would take a GPU cluster to brute-force the password.
- **10-Point Security Checklist**:
  - Length (Minimum 8, Recommended 12+)
  - Character Variety (Uppercase, Lowercase, Numbers, Symbols)
  - Common Password Detection (Checks against top 100+ most used passwords)
  - Pattern Detection (Sequential keys like `abc`, `123`, `qwerty`)
  - Repeated Character Detection (e.g., `aaaaaa`)
  - Dictionary Word Detection
- **Secure Password Generator**: Generates cryptographically strong passwords using the Web Crypto API.
- **Dark/Light Mode**: User preference saved via `localStorage`.
- **Responsive Design**: Works perfectly on mobile and desktop.

## 🛠️ Technical Stack

- **HTML5**: Semantic structure.
- **CSS3**: Modern layout with custom properties (CSS Variables), animations, and glassmorphism effects.
- **JavaScript (Vanilla)**: Core logic engine implemented as a modular IIFE (Immediately Invoked Function Expression) for easy integration.

## 📈 Security Methodology

### Entropy Scoring
PassGuard calculates entropy using the formula:
`E = L * log2(R)`
*Where **L** is the effective length (penalized for patterns) and **R** is the character pool size.*

### Scoring Algorithm
The score (0-100) is determined by:
1. **Length Bonus**: Up to 30 points.
2. **Variety Bonus**: 10 points each for Uppercase, Lowercase, Numbers, and Symbols.
3. **Entropy Bonus**: Up to 15 points.
4. **Hard Penalties**: Up to -40 points for common passwords or obvious patterns.

## 📂 Project Structure

```text
Password-Checker/
├── index.html   # Main UI & Controller
├── style.css    # Premium Design System
└── checker.js   # Core Logic Engine (Modular)
```

## 💻 How to Run Locally

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/passguard.git
   ```
2. Open `index.html` in any modern web browser (Chrome, Edge, Firefox).

## 🌐 Deploy to GitHub Pages

To show this off on your portfolio:
1. Go to your GitHub Repository **Settings**.
2. Navigate to **Pages** in the left sidebar.
3. Under **Build and deployment**, set the source to `Deploy from a branch`.
4. Select `main` (or `master`) and `/ (root)`.
5. Click **Save**. Your site will be live at `https://yourusername.github.io/passguard/`!

## 📄 License

This project is open-source and available under the [MIT License](LICENSE).

---
*Developed for Internship Cybersecurity Portfolio Project.*
