import { route } from '../../../lib/http';
import { current, setDns, setLocalDnsConfig, addBlockedDomain, removeBlockedDomain, generateHostsFile, blockThreatDomains, getLocalDnsConfig } from '../../../lib/dnsblock';
import * as hunt from '../../../lib/hunt';

export const POST = route(async ({ serial, action, set, domain, config, huntSerial }) => {
  if (action === 'local-dns') return setLocalDnsConfig(config ?? {});
  if (action === 'local-dns-get') return getLocalDnsConfig();
  if (action === 'block-add') return { blocklist: addBlockedDomain(serial, domain) };
  if (action === 'block-remove') return { blocklist: removeBlockedDomain(serial, domain) };
  if (action === 'hosts-file') return { content: generateHostsFile(serial) };
  if (action === 'block-threats') {
    const summary = hunt.status();
    if (huntSerial) {
      const run = hunt.state().current;
      if (run?.running && run.session.serial === huntSerial) {
        return blockThreatDomains(serial, run.session.summary());
      }
    }
    return blockThreatDomains(serial, summary);
  }
  return set ? setDns(serial, String(set)) : current(serial);
}, { serial: false });
