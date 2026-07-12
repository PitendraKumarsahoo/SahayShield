import 'dotenv/config';
import { GoogleGenAI } from '@google/genai';
import pkg from '@slack/bolt';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const { App } = pkg;

// Initialize Gemini Client
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

// In-Memory Statistics Store for the Slack App Home tab
const stats = {
  totalChecked: 0,
  highRiskCount: 0,
  recentScams: [] // Holds up to 3 objects: { text: string, pattern: string, date: string }
};

// Helper function to update statistics
function updateStats(text, result) {
  stats.totalChecked++;
  if (result.risk_level?.toLowerCase() === 'high') {
    stats.highRiskCount++;
  }
  const pattern = result.similar_scam_pattern;
  if (pattern && pattern.toLowerCase() !== 'null' && pattern.trim() !== '') {
    stats.recentScams.unshift({
      text: text.length > 50 ? text.substring(0, 50) + '...' : text,
      pattern: pattern,
      date: new Date().toLocaleTimeString()
    });
    if (stats.recentScams.length > 3) {
      stats.recentScams.pop();
    }
  }
}

// Multilingual UI translation dictionaries
const uiLabels = {
  english: {
    header: "🛡️ SahayShield Scam Check",
    headerImage: "🛡️ SahayShield Image Scan Result",
    status: "*Status:*",
    scannedMsg: "*Scanned Message:*",
    extractedMsg: "*Extracted Message:*",
    findings: "*Key Findings:*",
    pattern: "💡 *Similar Scam Pattern:*",
    button: "🚨 Report Scam",
    feedback: "Thank you for reporting this scam! Our security operations center (SOC) has been alerted. 🛡️",
    riskLow: "🟢 Low Risk",
    riskMedium: "🟡 Medium Risk",
    riskHigh: "🔴 High Risk",
    dupWarning: (count) => `⚠️ This pattern was reported ${count} times in this workspace recently.`
  },
  hindi: {
    header: "🛡️ सहायशील्ड स्कैम जांच",
    headerImage: "🛡️ सहायशील्ड इमेज स्कैन परिणाम",
    status: "*स्थिति:*",
    scannedMsg: "*स्कैन किया गया संदेश:*",
    extractedMsg: "*निकाला गया संदेश (OCR):*",
    findings: "*मुख्य निष्कर्ष:*",
    pattern: "💡 *समान स्कैम पैटर्न:*",
    button: "🚨 स्कैम रिपोर्ट करें",
    feedback: "इस स्कैम की रिपोर्ट करने के लिए धन्यवाद! हमारे सुरक्षा संचालन केंद्र (SOC) को सचेत कर दिया गया है। 🛡️",
    riskLow: "🟢 कम जोखिम (Low Risk)",
    riskMedium: "🟡 मध्यम जोखिम (Medium Risk)",
    riskHigh: "🔴 उच्च जोखिम (High Risk)",
    dupWarning: (count) => `⚠️ यह पैटर्न हाल ही में इस कार्यक्षेत्र में ${count} बार देखा गया है।`
  },
  odia: {
    header: "🛡️ ସହାୟଶିଲ୍ଡ ସ୍କାମ ଯାଞ୍ଚ",
    headerImage: "🛡️ ସହାୟଶିଲ୍ଡ ଇମେଜ୍ ସ୍କାନ୍ ଫଳାଫଳ",
    status: "*ସ୍ଥିତି:*",
    scannedMsg: "*ସ୍କାନ୍ ହୋଇଥିବା ବାର୍ତ୍ତା:*",
    extractedMsg: "*ଛବିରୁ ବାହାର କରାଯାଇଥିବା ବାର୍ତ୍ତା (OCR):*",
    findings: "*ମୁଖ୍ୟ ସୂଚନା:*",
    pattern: "💡 *ସମାନ ସ୍କାମ ପ୍ରକାର:*",
    button: "🚨 ସ୍କାମ ରିପୋର୍ଟ କରନ୍ତୁ",
    feedback: "ଏହି ସ୍କାମ ବିଷୟରେ ଜଣାଇଥିବାରୁ ଧନ୍ୟବାଦ! ଆମର ସୁରକ୍ଷା କାର୍ଯ୍ୟକ୍ଷମ କେନ୍ଦ୍ର (SOC) କୁ ଅବଗତ କରାଯାଇଛି। 🛡️",
    riskLow: "🟢 କମ୍ ବିପଦ (Low Risk)",
    riskMedium: "🟡 ମଧ୍ୟମ ବିପଦ (Medium Risk)",
    riskHigh: "🔴 ଉଚ୍ଚ ବିପଦ (High Risk)",
    dupWarning: (count) => `⚠️ ଏହି ପ୍ରକାର ସ୍କାମ ନିକଟରେ ଏହି କାର୍ଯ୍ୟକ୍ଷେତ୍ରରେ ${count} ଥର ଦେଖାଯାଇଛି।`
  }
};

/**
 * Common helper function that calls the Gemini API to detect scams/fraud
 * Supports raw text or base64 image input
 * @param {string|null} messageText 
 * @param {object|null} imagePart 
 * @returns {Promise<{risk_level: string, reasons: string[], similar_scam_pattern: string|null, detected_language: string, extracted_text: string|null}>}
 */
async function checkFraudRisk(messageText, imagePart = null) {
  if (!process.env.GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY environment variable is not set.");
  }

  const systemInstruction = `You are SahayShield, an advanced cybersecurity analysis system specializing in detecting fraud, scam patterns, social engineering, and security risks in message text or screenshots.

Analyze the provided input (which can be a text message or a screenshot image of a message).
If an image screenshot is provided, perform OCR to extract all visible text from it first.

You must return a JSON object containing:
1. risk_level: one of "low", "medium", or "high"
2. reasons: an array of strings outlining specific triggers, warning signs, or reasons for the classification
3. similar_scam_pattern: a string describing a similar known scam pattern if the message resembles one, or null if no similar scam pattern is identified.
4. detected_language: the detected language of the input text (one of: "english", "hindi", "odia", or "other").
5. extracted_text: the full raw text extracted from the screenshot (only if an image screenshot is provided), otherwise null.

Critical Instructions:
- Focus on warning signs like: urgent language, request for personal/financial info, spelling errors, suspicious links, lottery/prize claims, imposter messages, or pressure tactics.
- Multi-lingual Handling: If the input text is in Hindi or Odia (or a mix, like Hinglish/Odiash), detect this and translate the 'reasons' and 'similar_scam_pattern' fields into that same language (Hindi or Odia) so local users can read it. Keep 'risk_level' as one of the English literals: "low", "medium", or "high".`;

  let contents;
  if (imagePart) {
    contents = [
      imagePart,
      "Analyze this screenshot image for scam patterns. Read any text present in the image, extract it, and output the analysis in the JSON schema."
    ];
  } else {
    contents = messageText;
  }

  const response = await ai.models.generateContent({
    model: 'gemini-3.5-flash',
    contents: contents,
    config: {
      systemInstruction: systemInstruction,
      responseMimeType: 'application/json',
      responseSchema: {
        type: 'OBJECT',
        properties: {
          risk_level: { 
            type: 'STRING', 
            description: 'The overall risk classification of the message: low, medium, or high.' 
          },
          reasons: {
            type: 'ARRAY',
            items: { type: 'STRING' },
            description: 'List of specific warning signs, triggers, or reasons for this rating.'
          },
          similar_scam_pattern: {
            type: 'STRING',
            description: 'Description of similar known scam pattern, or null if not applicable.',
            nullable: true
          },
          detected_language: {
            type: 'STRING',
            description: 'The detected language of the input message (e.g. english, hindi, odia, or other).'
          },
          extracted_text: {
            type: 'STRING',
            description: 'OCR text extracted from the screenshot image, or null if text input.',
            nullable: true
          }
        },
        required: ['risk_level', 'reasons', 'similar_scam_pattern', 'detected_language', 'extracted_text']
      }
    }
  });

  let text = '';
  if (typeof response.text === 'function') {
    text = response.text();
  } else if (response.text) {
    text = response.text;
  } else if (response.candidates && response.candidates[0]?.content?.parts?.[0]) {
    text = response.candidates[0].content.parts[0].text;
  }

  if (!text) {
    throw new Error("Empty response from Gemini API");
  }

  try {
    return JSON.parse(text.trim());
  } catch (err) {
    console.error("Failed to parse Gemini response as JSON. Raw text:", text, err);
    throw new Error("Invalid response format from Gemini API");
  }
}

// ----------------------------------------------------
// Boot Mode Determination
// ----------------------------------------------------
const isMcpMode = process.argv.includes('--mcp') || process.env.RUN_MCP === 'true';

if (isMcpMode) {
  // Disable Slack app initialization and start MCP server
  startMcpServer();
} else {
  // Start Slack Bolt App
  startSlackApp();
}

/**
 * Initializes and starts the MCP stdio server
 */
async function startMcpServer() {
  // Ensure Bolt/other logs don't pollute stdout (only stderr is allowed for logs under stdio transport)
  const server = new Server(
    {
      name: "sahayshield",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return {
      tools: [
        {
          name: "check_fraud_risk",
          description: "Analyze a message text for potential fraud, phishing, social engineering, or scam risks using Gemini AI.",
          inputSchema: {
            type: "object",
            properties: {
              message: {
                type: "string",
                description: "The content of the message to analyze."
              }
            },
            required: ["message"]
          }
        }
      ]
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    console.error(`[MCP Tool Call] Received call for tool: ${name} with args:`, JSON.stringify(args));
    
    if (name === "check_fraud_risk") {
      const message = args?.message;
      if (!message) {
        throw new Error("Missing 'message' argument");
      }
      
      try {
        const result = await checkFraudRisk(message);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2)
            }
          ]
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Error analyzing message: ${error.message}`
            }
          ]
        };
      }
    }
    
    throw new Error(`Tool not found: ${name}`);
  });

  try {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error("SahayShield MCP Server running on stdio");
  } catch (error) {
    console.error("Failed to start MCP server:", error);
    process.exit(1);
  }
}

/**
 * Helper to count similar scams based on link matching and text overlap in recent history
 */
function countSimilarScams(currentText, messagesList) {
  const linkRegex = /(https?:\/\/[^\s]+)/g;
  const currentLinks = currentText.match(linkRegex) || [];
  
  let count = 0;
  const cleanCurrent = currentText.toLowerCase().replace(/[^a-z0-9]/g, '');
  
  for (const msg of messagesList) {
    if (!msg.text || msg.text === currentText) continue;
    
    // Check if any link matches
    const msgLinks = msg.text.match(linkRegex) || [];
    const hasSharedLink = currentLinks.some(link => msgLinks.includes(link));
    if (hasSharedLink && currentLinks.length > 0) {
      count++;
      continue;
    }
    
    // Check text overlap (Jaccard-like check)
    const cleanMsg = msg.text.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (cleanMsg.length > 15 && (cleanCurrent.includes(cleanMsg) || cleanMsg.includes(cleanCurrent))) {
      count++;
    }
  }
  return count;
}

/**
 * Initializes and starts the Slack Bolt application
 */
async function startSlackApp() {
  if (!process.env.SLACK_BOT_TOKEN || !process.env.SLACK_SIGNING_SECRET) {
    console.error("Error: SLACK_BOT_TOKEN and SLACK_SIGNING_SECRET must be set in your environment.");
    process.exit(1);
  }

  const app = new App({
    token: process.env.SLACK_BOT_TOKEN,
    signingSecret: process.env.SLACK_SIGNING_SECRET,
    port: parseInt(process.env.PORT || '3000', 10),
    customRoutes: [
      {
        path: '/',
        method: ['GET'],
        handler: (req, res) => {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end('<h1>🛡️ SahayShield Slack App is running!</h1><p>The server is active and waiting for Slack slash commands on the event endpoint.</p>');
        }
      }
    ]
  });

  // Slash command handler
  app.command('/scamcheck', async ({ command, ack, respond, client }) => {
    await ack();
    const text = command.text;
    if (!text || text.trim() === '') {
      await respond({
        text: "Usage: `/scamcheck <message text>`",
        response_type: "ephemeral"
      });
      return;
    }

    try {
      console.log(`Processing scam check for command input: "${text.substring(0, 50)}..."`);
      
      // Query recent channel history for duplicates
      let similarCount = 0;
      try {
        const historyResult = await client.conversations.history({
          channel: command.channel_id,
          limit: 50
        });
        similarCount = countSimilarScams(text, historyResult.messages || []);
      } catch (historyErr) {
        console.error("Failed to query channel history for duplicates:", historyErr.message);
      }

      const result = await checkFraudRisk(text);
      console.log(`Scam check completed successfully! Risk Level: ${result.risk_level}`);

      // Update statistics
      updateStats(text, result);

      const lang = result.detected_language || 'english';
      const ui = uiLabels[lang] || uiLabels.english;

      const risk_level = result.risk_level || 'low';
      const reasons = result.reasons || [];
      const similar_scam_pattern = result.similar_scam_pattern;

      let riskEmoji = '🟢';
      let riskText = ui.riskLow;
      if (risk_level.toLowerCase() === 'high') {
        riskEmoji = '🔴';
        riskText = ui.riskHigh;
      } else if (risk_level.toLowerCase() === 'medium' || risk_level.toLowerCase() === 'amber') {
        riskEmoji = '🟡';
        riskText = ui.riskMedium;
      }

      const blocks = [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: ui.header,
            emoji: true
          }
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.status} ${riskEmoji} *${riskText.toUpperCase()}*`
          }
        }
      ];

      // Add duplicate warning banner if duplicates found
      if (similarCount > 0) {
        const bannerText = ui.dupWarning ? ui.dupWarning(similarCount) : `⚠️ This pattern was reported ${similarCount} times in this workspace recently.`;
        blocks.push({
          type: "section",
          text: {
            type: "mrkdwn",
            text: bannerText
          }
        });
      }

      blocks.push(
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.scannedMsg}\n> ${text.length > 200 ? text.substring(0, 200) + '...' : text}`
          }
        },
        {
          type: "divider"
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.findings}\n${reasons.map(r => `• ${r}`).join('\n') || '• No significant warning signs found.'}`
          }
        }
      );

      if (similar_scam_pattern && similar_scam_pattern.toLowerCase() !== 'null' && similar_scam_pattern.trim() !== '') {
        blocks.push({
          type: "context",
          elements: [
            {
              type: "mrkdwn",
              text: `${ui.pattern} ${similar_scam_pattern}`
            }
          ]
        });
      }

      blocks.push(
        {
          type: "divider"
        },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: {
                type: "plain_text",
                text: ui.button,
                emoji: true
              },
              style: "danger",
              action_id: "report_scam"
            }
          ]
        }
      );

      await respond({
        blocks: blocks,
        response_type: "in_channel"
      });
    } catch (error) {
      console.error("Scamcheck processing error:", error);
      await respond({
        text: `❌ *Error processing scam check:* ${error.message}`,
        response_type: "ephemeral"
      });
    }
  });

  // Action listener for report scam button
  app.action('report_scam', async ({ ack, body, respond }) => {
    await ack();
    await respond({
      text: "🚨 Thank you for reporting! / रिपोर्ट करने के लिए धन्यवाद! / ରିପୋର୍ଟ କରିଥିବାରୁ ଧନ୍ୟବାଦ! 🛡️",
      response_type: "ephemeral"
    });
  });

  // App Home tab listener
  app.event('app_home_opened', async ({ event, client }) => {
    try {
      const recentBlocks = stats.recentScams.map((scam, index) => [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*${index + 1}. [${scam.date}] ${scam.pattern}*\n> _${scam.text}_`
          }
        }
      ]).flat();

      const blocks = [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: "🛡️ SahayShield Dashboard",
            emoji: true
          }
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: "Welcome to SahayShield! Here is the live status of fraud protection in this workspace."
          }
        },
        {
          type: "divider"
        },
        {
          type: "section",
          fields: [
            {
              type: "mrkdwn",
              text: `*Total Scams Checked:*\n*${stats.totalChecked}*`
            },
            {
              type: "mrkdwn",
              text: `*High-Risk Scams Detected:*\n*${stats.highRiskCount}*`
            }
          ]
        },
        {
          type: "divider"
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: "*🕒 Recent Scam Patterns Detected:*"
          }
        }
      ];

      if (recentBlocks.length === 0) {
        blocks.push({
          type: "section",
          text: {
            type: "mrkdwn",
            text: "_No scams detected in this session yet._"
          }
        });
      } else {
        blocks.push(...recentBlocks);
      }

      await client.views.publish({
        user_id: event.user,
        view: {
          type: "home",
          blocks: blocks
        }
      });
    } catch (error) {
      console.error("Error publishing Home tab:", error);
    }
  });

  // App Mention listener for scanning images/screenshots
  app.event('app_mention', async ({ event, client }) => {
    const files = event.files || [];
    
    // Check if user uploaded files
    if (files.length === 0) {
      await client.chat.postEphemeral({
        channel: event.channel,
        user: event.user,
        text: "Mention me with a screenshot of a suspicious message to scan it! 🛡️"
      });
      return;
    }

    const firstFile = files[0];
    const mimeType = firstFile.mimetype || '';
    
    // Ensure the file is an image
    if (!mimeType.startsWith('image/')) {
      await client.chat.postEphemeral({
        channel: event.channel,
        user: event.user,
        text: "Please upload an image file (PNG, JPG, etc.) for screenshot analysis."
      });
      return;
    }

    try {
      console.log(`Downloading and processing image scan for file: ${firstFile.name}`);
      
      // Ephemeral status message
      await client.chat.postEphemeral({
        channel: event.channel,
        user: event.user,
        text: "📥 Downloading image and running OCR fraud scan with Gemini AI... Please wait."
      });

      // Download file using native fetch and the bot token
      const res = await fetch(firstFile.url_private_download || firstFile.url_private, {
        headers: {
          'Authorization': `Bearer ${process.env.SLACK_BOT_TOKEN}`
        }
      });

      if (!res.ok) {
        throw new Error(`Slack download returned status ${res.status}`);
      }

      const buffer = await res.arrayBuffer();
      const base64Data = Buffer.from(buffer).toString('base64');
      
      const imagePart = {
        inlineData: {
          data: base64Data,
          mimeType: mimeType
        }
      };

      // Call Gemini multimodal API
      const result = await checkFraudRisk(null, imagePart);
      console.log(`Image scan completed successfully! Risk Level: ${result.risk_level}`);

      // Update statistics
      const extractedText = result.extracted_text || 'No text extracted';
      updateStats(extractedText, result);

      // Format Block Kit message based on language
      const lang = result.detected_language || 'english';
      const ui = uiLabels[lang] || uiLabels.english;

      const risk_level = result.risk_level || 'low';
      const reasons = result.reasons || [];
      const similar_scam_pattern = result.similar_scam_pattern;

      let riskEmoji = '🟢';
      let riskText = ui.riskLow;
      if (risk_level.toLowerCase() === 'high') {
        riskEmoji = '🔴';
        riskText = ui.riskHigh;
      } else if (risk_level.toLowerCase() === 'medium' || risk_level.toLowerCase() === 'amber') {
        riskEmoji = '🟡';
        riskText = ui.riskMedium;
      }

      const blocks = [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: ui.headerImage,
            emoji: true
          }
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.status} ${riskEmoji} *${riskText.toUpperCase()}*`
          }
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.extractedMsg}\n> ${extractedText.length > 200 ? extractedText.substring(0, 200) + '...' : extractedText}`
          }
        },
        {
          type: "divider"
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${ui.findings}\n${reasons.map(r => `• ${r}`).join('\n') || '• No significant warning signs found.'}`
          }
        }
      ];

      if (similar_scam_pattern && similar_scam_pattern.toLowerCase() !== 'null' && similar_scam_pattern.trim() !== '') {
        blocks.push({
          type: "context",
          elements: [
            {
              type: "mrkdwn",
              text: `${ui.pattern} ${similar_scam_pattern}`
            }
          ]
        });
      }

      blocks.push(
        {
          type: "divider"
        },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: {
                type: "plain_text",
                text: ui.button,
                emoji: true
              },
              style: "danger",
              action_id: "report_scam"
            }
          ]
        }
      );

      // Post result publicly in the channel where the bot was mentioned
      await client.chat.postMessage({
        channel: event.channel,
        blocks: blocks,
        text: `SahayShield Image Scan Result: ${riskText}`
      });

    } catch (error) {
      console.error("Image scan processing error:", error);
      await client.chat.postEphemeral({
        channel: event.channel,
        user: event.user,
        text: `❌ *Error scanning screenshot:* ${error.message}`
      });
    }
  });

  try {
    await app.start();
    console.log(`⚡️ SahayShield Slack Bolt app is running on port ${process.env.PORT || 3000}!`);
  } catch (error) {
    console.error("Failed to start Slack Bolt app:", error);
    process.exit(1);
  }
}
