# 🛡️ SahayShield

AI-powered Slack agent that protects rural India from financial fraud and scam messages.

![Slack](https://img.shields.io/badge/Slack-4A154B?style=for-the-badge&logo=slack&logoColor=white)
![MCP](https://img.shields.io/badge/Model%20Context%20Protocol-000000?style=for-the-badge)
![Gemini AI](https://img.shields.io/badge/Google%20Gemini-8E75C2?style=for-the-badge&logo=googlegemini&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)

---

## Problem

In rural India, gig workers and microfinance customers frequently fall prey to sophisticated financial scams. These often arrive via SMS or WhatsApp in the form of:
*   **Fake KYC updates** (threatening to block bank accounts or SIM cards)
*   **OTP scams** (tricking users into sharing authentication codes)
*   **Fake lottery wins** or cash prize promises
*   **Illegal loan apps** offering instant credit under coercive terms

Due to a lack of digital literacy and cybersecurity awareness, many of these users struggle to identify warning signs, leading to significant, life-altering financial losses.

---

## What SahayShield Does

SahayShield brings safety directly into community and enterprise Slack workspaces via a single command:
*   **`/scamcheck <message>`**: Users can paste any suspicious SMS or message. SahayShield's AI instantly scans it for fraudulent intent, spelling out warning signs and risk levels.
*   **Duplicate-Pattern Detection**: It checks workspace message history to alert community admins if the same scam or phishing link is being circulated to multiple users.
*   **Multilingual Support**: In addition to English, it supports local Indian languages like **Hindi** and **Odia** (translating scam patterns and reasons so users can understand the threat in their native tongue).
*   **Screenshot/Image Scanning**: Users can mention the bot and upload a screenshot or image of a message; SahayShield will perform OCR and analyze the image content automatically.
*   **App Home Dashboard**: Displays live session statistics on total scams scanned, high-risk flags raised, and a feed of recent scam types detected.

---

## How It Works (Architecture)

SahayShield integrates a Slack app with a Model Context Protocol (MCP) server:

1.  **User Input**: A user triggers the `/scamcheck` command or mentions the bot with a screenshot.
2.  **Slack Bolt App**: The Node.js Slack Bolt application handles the webhook event, downloads attachments (if any), and queries workspace history to detect duplicate patterns.
3.  **MCP Integration**: The application routes the data through an **MCP server** which exposes `check_fraud_risk` as a callable tool. This complies fully with the Model Context Protocol standard.
4.  **AI Analysis**: The MCP server interacts with the **Google Gemini API (`gemini-3.5-flash`)** to process the text/image and returns a structured JSON response containing:
    *   `risk_level` (low, medium, high)
    *   `reasons` (detailed red flags)
    *   `similar_scam_pattern` (known templates)
    *   `detected_language` (for local translations)
5.  **Response Delivery**: The Slack Bolt app converts the analysis into rich **Slack Block Kit** elements, complete with dynamic alerts and an interactive **"Report Scam"** button.

---

## Tech Stack

*   **Runtime**: Node.js
*   **Slack Integration**: Slack Bolt SDK, Slack Block Kit
*   **AI Engine**: Google Gemini API (`gemini-3.5-flash`) via the official `@google/genai` SDK
*   **Architecture**: Model Context Protocol (MCP) SDK
*   **Deployment**: Render
*   **Tunneling**: ngrok (for local development webhooks)

---

## Features

-   **Instant Fraud Risk Scoring**: Real-time risk grading (Low 🟢, Medium 🟡, High 🔴) for copy-pasted messages via `/scamcheck`.
-   **MCP Tool Integration**: Standardized `check_fraud_risk` tool execution under the MCP schema.
-   **Duplicate Scam Pattern Detection**: Compares incoming reports against the last 50 channel messages to warn of active phishing waves.
-   **Native Multilingual Support**: Detects and translates output parameters into **Hindi** and **Odia** for non-English speakers.
-   **Interactive reporting**: Features an interactive "Report Scam" button to alert security operation centers (SOC).
-   **Live Statistics Dashboard**: An App Home tab displaying total scans, high-risk detection counts, and recent scam trends.
-   **Screenshot OCR Scanning**: Direct analysis of screenshot images shared via bot mention (`@SahayShield`).

---

## Setup & Installation

Follow these steps to set up and run SahayShield locally:

### 1. Clone the Repository
```bash
git clone https://github.com/PitendraKumarsahoo/SahayShield.git
cd SahayShield
```

### 2. Install Dependencies
```bash
npm install
```

### 3. Configure Environment Variables
Create a `.env` file in the root directory by copying the example:
```bash
cp .env.example .env
```
Fill in the following credentials:
```env
SLACK_BOT_TOKEN=xoxb-your-bot-token
SLACK_SIGNING_SECRET=your-signing-secret
GEMINI_API_KEY=your-gemini-api-key
PORT=3000
```

### 4. Run the Project
Start the Slack Bolt application:
```bash
npm start
```

### 5. Configure the Slack App
1.  Go to the [Slack API Console](https://api.slack.com/apps).
2.  Enable **Slash Commands** and create `/scamcheck`.
3.  Set the Request URL of the command to your public server endpoint (e.g., `https://your-domain.ngrok-free.dev/slack/events`).
4.  Enable **Event Subscriptions** and subscribe to `app_mention` and `app_home_opened` events.
5.  Install the app to your workspace and copy the tokens into your `.env` file.

---

## Demo

*   **Demo Video**: [Demo video link here]
*   **Screenshots**: [Screenshot here]

---

## Built For

Built solo for the **Slack Agent Builder Challenge** (specifically under the **Slack Agent for Good** track).

---

## Author

**Pitendra Kumar Sahoo**
*   B.Tech Computer Science & Engineering student
*   GIET University, Gunupur, Odisha, India
*   GitHub: [@PitendraKumarsahoo](https://github.com/PitendraKumarsahoo)

---

## Future Scope

*   **Real Dataset Training**: Integrating live feeds of verified local SMS fraud records from Indian cyber cells.
*   **Grassroots Partnerships**: Deploying workspaces in collaboration with local rural microfinance institutions (MFIs) and NGOs.
*   **Voice Reporting**: Adding voice-note recording and transcribing to make scam analysis accessible to low-literacy users.
