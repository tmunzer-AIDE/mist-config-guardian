// The SLE client's metric keys, spelled the way the design renders them.
const METRIC_LABELS: Record<string, string> = {
  'failed-to-connect': 'Connection success',
  'ap-availability': 'AP availability',
  'switch-bandwidth': 'Switch bandwidth',
  'gateway-bandwidth': 'Gateway bandwidth',
  'application-health': 'Application health',
  'time-to-connect': 'Time to connect',
  'successful-connect': 'Successful connect',
  throughput: 'Throughput',
  roaming: 'Roaming',
  capacity: 'Capacity',
  coverage: 'Coverage',
  'ap-health': 'AP health',
  'switch-throughput': 'Switch throughput',
  'switch-health': 'Switch health',
  'switch-stc': 'Switch STC',
  'switch-stc-new': 'Switch STC (new)',
  'gateway-health': 'Gateway health',
  'wan-link-health': 'WAN link health',
};

export function metricLabel(key: string): string {
  const known = METRIC_LABELS[key];
  if (known) {
    return known;
  }
  const words = key.replace(/[-_]/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}
