'use strict';
module.exports = {
  prefix: 'zovoApacheHtaccess',
  triesKey: 'zovoApacheHtaccess.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditApacheHtaccessConfig', title: 'Audit Apache and .htaccess config', command: 'zovoApacheHtaccess.auditApacheHtaccessConfig' },
    { id: 'diffApacheHtaccessConfig', title: 'Compare two Apache configs', command: 'zovoApacheHtaccess.diffApacheHtaccessConfig' },
    { id: 'exportApacheHtaccessInventory', title: 'Export Apache config report', command: 'zovoApacheHtaccess.exportApacheHtaccessInventory' },
  ],
};
