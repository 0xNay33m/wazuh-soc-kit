#!/usr/local/bin/php
<?php
// wazuh_pf_block.php - helper ON pfSense. Turns add|delete into a pf table change.
// Deploy to /usr/local/bin/wazuh_pf_block.php (0755). Table name == the firewall
// alias created in Firewall > Aliases (default WZ_BLOCK).
$TABLE  = 'WZ_BLOCK';
$action = isset($argv[1]) ? $argv[1] : '';
$ip     = isset($argv[2]) ? trim($argv[2]) : '';
if (!in_array($action, array('add','delete'), true)) { fwrite(STDERR, "usage: wazuh_pf_block.php add|delete IPv4\n"); exit(2); }
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { fwrite(STDERR, "invalid IPv4: $ip\n"); exit(2); }
exec('/sbin/pfctl -t ' . $TABLE . ' -T ' . $action . ' ' . escapeshellarg($ip) . ' 2>&1', $out, $rc);
echo implode("\n", $out) . "\n";
exit($rc);
