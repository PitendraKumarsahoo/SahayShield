import { spawn } from 'child_process';
import 'dotenv/config';

// Start the MCP server in a child process
const mcpProcess = spawn('node', ['index.js', '--mcp'], {
  env: { ...process.env, GEMINI_API_KEY: process.env.GEMINI_API_KEY }
});

mcpProcess.stdout.on('data', (data) => {
  console.log(`[MCP Stdout RAW]:\n${data.toString()}`);
});

mcpProcess.stderr.on('data', (data) => {
  console.log(`[MCP Stderr LOG]: ${data.toString().trim()}`);
});

mcpProcess.on('close', (code) => {
  console.log(`MCP server exited with code ${code}`);
});

// Helper to write JSON-RPC requests
function sendRequest(request) {
  console.log(`\n--- Sending JSON-RPC Request: ${request.method} ---`);
  mcpProcess.stdin.write(JSON.stringify(request) + '\n');
}

// Request tools/list
setTimeout(() => {
  sendRequest({
    jsonrpc: "2.0",
    id: "req-1",
    method: "tools/list",
    params: {}
  });
}, 1000);

// Request tools/call (KYC scam message)
setTimeout(() => {
  sendRequest({
    jsonrpc: "2.0",
    id: "req-2",
    method: "tools/call",
    params: {
      name: "check_fraud_risk",
      arguments: {
        message: "Dear customer your SBI account will be blocked today, please update your KYC immediately by clicking this link: http://bit.ly/sbi-kyc-update"
      }
    }
  });
}, 3000);

// Close process after test completes
setTimeout(() => {
  console.log('\nClosing MCP test...');
  mcpProcess.stdin.end();
  mcpProcess.kill();
}, 30000);
