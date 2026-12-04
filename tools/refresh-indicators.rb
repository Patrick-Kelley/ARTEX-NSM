require 'csv'

source = File.expand_path(ARGV.fetch(0))
pin = '354e8a309803730b8f01fba1489aa0ea00d38ae6'
table = IO.popen(['git', '-C', source, 'show', "#{pin}:iocs/indicators.csv"], &:read)
abort 'Pinned source unavailable' unless $?.success?
rows = CSV.parse(table, headers: true).select { |row| row['framework'].split.include?('artex') }
root = File.expand_path('..', __dir__)
addresses = rows.select { |row| row['type'] == 'ipv4' }
%w[medium low].each_with_index do |confidence, index|
  values = addresses.select { |row| row['confidence'] == confidence }.map { |row| row['value'] }.uniq.sort.join(',')
  rule = "alert ip $HOME_NET any <> [#{values}] any (msg:\"LOCAL Historical ARTEX-associated IP sighting - #{confidence} confidence\"; flow:to_server; threshold:type limit, track by_both, count 1, seconds 3600; metadata:review_by 2027_01_03; sid:#{1004830 + index * 2}; rev:2;)"
  filename = confidence == 'medium' ? 'campaign-ip.rules' : 'optional/low-confidence-ip.rules'
  Dir.mkdir(File.join(root, 'optional')) unless Dir.exist?(File.join(root, 'optional'))
  File.write(File.join(root, filename), rule + "\n")
end
types = { 'ipv4' => 'ADDR', 'user_agent' => 'SOFTWARE', 'domain' => 'DOMAIN', 'sha256' => 'FILE_HASH', 'url' => 'URL' }
intel = rows.map do |row|
  type = types[row['type']]
  next unless type
  value = row['value']
  type = 'SUBNET' if type == 'ADDR' && value.include?('/')
  value = value.sub(%r{\Ahttps?://}i, '') if type == 'URL'
  [value, "Intel::#{type}", "ThreatDefence-ARTEX-#{row['confidence']}"].join("\t")
end.compact
File.write(File.join(root, 'campaign.intel'), (["#fields\tindicator\tindicator_type\tmeta.source"] + intel.uniq.sort).join("\n") + "\n")