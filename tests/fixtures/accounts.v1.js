// An accounts.js in the format of version 1.x of the extension. The secrets are the public sample
// seeds of RFC 4226 / RFC 6238, not real ones.
// 本机的 MFA 账号，明文保存。要增删账号或改显示名，直接改这个文件，
// 然后到 chrome://extensions 点本扩展卡片上的刷新按钮，改动才会生效。
window.MFA_ACCOUNTS = [
  { "name": "GitHub:alice", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "added": "2024-01-01 00:00:00" },
  // { "name": "Commented:out", "secret": "JBSWY3DPEHPK3PXP" },
  { "name": "Fixture:old-version", "secret": "mfrggzdfmztwq2lk" },
];
