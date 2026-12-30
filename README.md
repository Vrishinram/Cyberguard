<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=210&section=header&text=CyGuard&fontSize=54&fontColor=FFFFFF&fontAlignY=38&desc=Real-Time%20Password%20Strength%20Analyzer%20%26%20Entropy%20Evaluator&descAlignY=58&descSize=16" width="100%" alt="CyGuard Banner"/>

<p>
  <strong>A privacy-first, client-side password strength analyzer featuring Shannon entropy scoring, crack-time estimation, keyboard/common-password detection, and k-anonymity breach checking via Have I Been Pwned.</strong>
</p>

<p>
  <a href="https://vrishinram.github.io/Cyberguard/"><img src="https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-00D4AA?style=for-the-badge&logo=githubpages&logoColor=black" alt="Live Demo"/></a>
  <img src="https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="JavaScript"/>
  <img src="https://img.shields.io/badge/CSS3-Glassmorphism-1572B6?style=for-the-badge&logo=css3&logoColor=white" alt="CSS3"/>
  <img src="https://img.shields.io/badge/Privacy-100%25%20Client--Side-10B981?style=for-the-badge" alt="Client-Side"/>
</p>

<p>
  <a href="#-overview">Overview</a> &bull;
  <a href="#-key-features">Features</a> &bull;
  <a href="#-architecture">Architecture</a> &bull;
  <a href="#-scoring--criteria">Scoring</a> &bull;
  <a href="#-quick-start">Quick Start</a> &bull;
  <a href="#-project-structure">Structure</a>
</p>

</div>

---

## 🎯 Overview

**CyGuard** (`Cyberguard`) is a zero-backend, glassmorphic password security toolkit that runs **100% in your browser**. Your passwords never leave your device — even Have I Been Pwned breach lookups use **k-anonymity**, transmitting only the first 5 characters of a SHA-1 hash.

> [!TIP]
> Launch it immediately at **[vrishinram.github.io/Cyberguard](https://vrishinram.github.io/Cyberguard/)** — zero setup or installation needed.

---

## ✨ Key Features

| Feature | Details |
| :--- | :--- |
| **Shannon Entropy Scoring** | Real-time calculation of length, character pool size &amp; randomness (bits) |
| **Crack-Time Estimation** | Estimates brute-force resistance from entropy and charset complexity |
| **Pattern &amp; Dictionary Checks** | Flags top 200 common passwords, repeated characters &amp; keyboard sequences (`qwerty`, `asdfgh`, etc.) |
| **k-Anonymity Breach Detection** | Checks Have I Been Pwned API sending only a 5-char hash prefix |
| **Strong Password Generator** | Instant suggestions &amp; one-click strong random password generation |
| **Local History &amp; Learn Hub** | Reuse prevention via browser `localStorage` (`cyguard_history`) plus security best-practices guide |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    PW["Password Input (Client Browser)"] --> ENT["Entropy & Charset Analyzer"]
    PW --> PAT["Common Password & Keyboard Pattern Check"]
    PW --> SHA["SHA-1 Hash (First 5 Chars Only)"]
    SHA --> HIBP["Have I Been Pwned API (k-Anonymity)"]
    ENT & PAT & HIBP --> UI["Strength Meter, Crack Time & Criteria Checklist"]
    PW -.->|"Local Only"| LS[("localStorage (cyguard_history)")]
```

---

## 📊 Scoring &amp; Criteria

| Range | Tier | Criteria Checked |
| :---: | :--- | :--- |
| `0 – 20` | 🔴 **Very Weak** | Min 8 chars, Uppercase (`A–Z`), Lowercase (`a–z`) |
| `21 – 40` | 🟠 **Weak** | Digits (`0–9`), Special characters (`!@#$%^&*`) |
| `41 – 60` | 🟡 **Fair** | No excessive repeats |
| `61 – 80` | 🟢 **Good** | Not in common password set |
| `81 – 100` | ✅ **Strong** | No keyboard sequences &amp; high entropy |

---

## 🛠️ Tech Stack

- **HTML5 / CSS3**: Glassmorphism design system, grid glow backdrop, responsive animations
- **Vanilla JavaScript (ES6+)**: Client-side entropy engine, k-anonymity lookup, generator &amp; `localStorage`
- **Typography**: Inter &amp; JetBrains Mono (Google Fonts)

---

## 🚀 Quick Start

```bash
git clone https://github.com/Vrishinram/Cyberguard.git
cd Cyberguard

# Open index.html directly, or serve locally:
python -m http.server 8000
# Open http://localhost:8000
```

---

## 📁 Project Structure

```text
Cyberguard/
├── index.html      # Analyzer, History & Learn sections
├── index.css       # Dark glassmorphism styles & animations
├── app.js          # Entropy engine, pattern checks, HIBP k-anonymity & UI
└── README.md
```

---

## 📄 License

Distributed under the **MIT License**. Always use a trusted password manager for storing sensitive credentials.

---

<div align="center">

<p><strong>Built with 🔐 by Vrishin Ram K</strong></p>

<p>
  <a href="https://github.com/Vrishinram"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"/></a>
  <a href="https://linkedin.com/in/vrishin-ram-k"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"/></a>
  <a href="https://portfolio-vrishinrams-projects.vercel.app"><img src="https://img.shields.io/badge/Portfolio-00D4AA?style=for-the-badge&logo=googlechrome&logoColor=black" alt="Portfolio"/></a>
</p>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=90&section=footer" width="100%" alt="Footer Wave"/>

</div>
