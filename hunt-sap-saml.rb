require 'json'
require 'ipaddr'
require 'time'

# Retrospective hunt for the CVE-2026-120017 request sequence. Logs do not hold the request body, so
# this reads the shape of the traffic, not the SAML response: who fetched the service provider
# metadata, who posted to the assertion consumer service, how fast, and with which headers.
# Input is Zeek http.log as JSON, or an access log in common or combined format.
module SAPSAMLHunt
  METADATA = %r{\A/+sap(?:\([^/]*\))?/+saml2/+sp/+metadata/?\z}i
  ACS = %r{\A/+sap(?:\([^/]*\))?/+saml2/+sp/+acs(?:/.*)?\z}i
  LAUNCHPAD = %r{\A/+sap(?:\([^/]*\))?/+bc/+ui2/+flp(?:/.*)?\z}i
  ACCESS = /\A(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+)[^"]*" (\d{3}) \S+(?: "([^"]*)" "([^"]*)")?/

  # Returns nil for a line that is not a request to one of the three paths.
  def self.parse(line, local_nets = [])
    line = line.strip
    if line.start_with?('{')
      row = JSON.parse(line)
      return unless row['id.orig_h'] && row['ts'] && row['method'] && row['uri']
      record = {ts: row['ts'].to_f, source: forwarded(row, local_nets) || row['id.orig_h'],
                server: (row['host'] || row['id.resp_h']).to_s.downcase, method: row['method'], uri: row['uri'],
                status: row['status_code'], agent: row['user_agent'], headers: true,
                browser: !!(row['referrer'] || row['origin'])}
    elsif (match = ACCESS.match(line))
      record = {ts: Time.strptime(match[2], '%d/%b/%Y:%H:%M:%S %z').to_f, source: match[1], server: '-',
                method: match[3], uri: match[4], status: match[5].to_i, agent: match[7],
                headers: !match[6].nil?, browser: !match[6].nil? && match[6] != '-'}
    else
      return
    end
    path = record[:uri].split('?', 2).first.to_s.gsub(/%([0-9a-fA-F]{2})/) { $1.hex.chr }
    record[:kind] = if METADATA.match?(path) then :metadata
                    elsif ACS.match?(path) && record[:method] == 'POST' then :acs
                    elsif LAUNCHPAD.match?(path) && record[:method] != 'POST' then :launchpad
                    end
    record if record[:kind]
  rescue JSON::ParserError, ArgumentError
    nil
  end

  # The client a local proxy named, read as the Zeek script does: from the right, skipping local hops.
  def self.forwarded(row, local_nets)
    return unless local_nets.any? { |network| network.include?(row['id.orig_h']) }
    Array(row['proxied']).each do |entry|
      next unless entry.to_s.start_with?('X-FORWARDED-FOR -> ')
      entry.to_s.sub('X-FORWARDED-FOR -> ', '').split(',').reverse_each do |hop|
        address = hop.strip.sub(/\A(\d+\.\d+\.\d+\.\d+):\d+\z/, '\1')
        begin
          return address unless local_nets.any? { |network| network.include?(address) }
        rescue IPAddr::InvalidAddressError
          next
        end
      end
    end
    nil
  end

  def self.summary(posts)
    {posts: posts.size, first: posts.first[:ts].to_i, last: posts.last[:ts].to_i,
     statuses: posts.map { |post| post[:status] }.compact.group_by(&:itself).map { |status, seen| [status, seen.size] }.sort.to_h,
     user_agents: posts.map { |post| post[:agent] }.compact.uniq.first(5)}
  end

  def self.run(records, window: 3600, burst: 3, burst_seconds: 30)
    pairs = Hash.new { |table, key| table[key] = [] }
    records.each { |record| pairs[[record[:source], record[:server]]] << record if record }
    pairs.each do |(source, server), rows|
      rows.sort_by! { |row| row[:ts] }
      base = {source: source, server: server}
      fetches = rows.select { |row| row[:kind] == :metadata }
      posts = rows.select { |row| row[:kind] == :acs }
      unless fetches.empty?
        yield base.merge(hunt: 'sap_saml_metadata_fetch', requests: fetches.size, first: fetches.first[:ts].to_i,
                         last: fetches.last[:ts].to_i,
                         user_agents: fetches.map { |fetch| fetch[:agent] }.compact.uniq.first(5))
      end
      next if posts.empty?

      fetch = fetches.find { |row| posts.any? { |post| post[:ts].between?(row[:ts], row[:ts] + window) } }
      if fetch
        after = posts.select { |post| post[:ts].between?(fetch[:ts], fetch[:ts] + window) }
        between = rows.any? { |row| row[:kind] == :launchpad && row[:ts].between?(fetch[:ts], after.first[:ts]) }
        yield base.merge(hunt: 'sap_saml_metadata_then_acs', metadata_at: fetch[:ts].to_i,
                         launchpad_between: between).merge(summary(after))
      end

      run = posts.each_index.map { |index| posts[index..].take_while { |post| post[:ts] - posts[index][:ts] <= burst_seconds } }
                 .max_by(&:size)
      yield base.merge(hunt: 'sap_saml_acs_burst', seconds: burst_seconds).merge(summary(run)) if run.size >= burst

      scripted = posts.select { |post| post[:headers] && !post[:browser] }
      yield base.merge(hunt: 'sap_saml_acs_without_referrer').merge(summary(scripted)) unless scripted.empty?
    end
  end
end

if $PROGRAM_NAME == __FILE__
  networks = ENV.fetch('LOCAL_NETS', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128,fc00::/7').split(',').map { |net| IPAddr.new(net) }
  records = ARGF.each_line.lazy.map { |line| SAPSAMLHunt.parse(line.scrub, networks) }
  SAPSAMLHunt.run(records, window: Integer(ENV.fetch('WINDOW', '3600'))) { |hit| puts JSON.generate(hit) }
end
