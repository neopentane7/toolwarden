// Resolve the pinned npm-exec runtime; never load or print OAuth credentials.
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const state = path.join(root, '.gmail_demo');
const candidates = (process.env.PATH || process.env.Path || '').split(path.delimiter)
  .map(dir => path.resolve(dir, '..', '@klodr', 'gmail-mcp', 'dist', 'index.js'));
const entry = candidates.find(file => fs.existsSync(file));
if (!entry) throw new Error('The pinned Gmail package was not found on the npm-exec path.');
const manifest = JSON.parse(fs.readFileSync(path.resolve(entry, '..', '..', 'package.json'), 'utf8'));
if (manifest.version !== '3.0.1') throw new Error('Unexpected Gmail MCP version.');
if (process.versions.node !== '24.18.1') throw new Error('Unexpected isolated Node version.');
fs.mkdirSync(state, { recursive: true });
const oauth = path.join(state, 'gcp-oauth.keys.json');
const credentials = path.join(state, 'credentials.json');
const config = {mcpServers: {gmail: {command: process.execPath, args: [entry], env: {
  GMAIL_OAUTH_PATH: oauth, GMAIL_CREDENTIALS_PATH: credentials,
  GMAIL_MCP_STATE_DIR: state, GMAIL_MCP_DOWNLOAD_DIR: path.join(state, 'downloads'),
  GMAIL_MCP_ATTACHMENT_DIR: path.join(state, 'attachments')
}}}};
const configPath = path.join(state, 'gmail-mcp.config.json');
fs.writeFileSync(configPath, JSON.stringify(config, null, 2));
console.log(JSON.stringify({node: process.execPath, entry, oauth, credentials, configPath,
  nodeVersion: process.versions.node, serverVersion: manifest.version}));
