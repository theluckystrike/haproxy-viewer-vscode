'use strict';
module.exports = {
  prefix: 'zovoHaproxy',
  triesKey: 'zovoHaproxy.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit HAProxy TLS, timeouts and ACLs', command: 'zovoHaproxy.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two HAProxy config files', command: 'zovoHaproxy.diffConfigs' },
    { id: 'exportTopology', title: 'Export Mermaid topology and inventory', command: 'zovoHaproxy.exportTopology' },
  ],
};
