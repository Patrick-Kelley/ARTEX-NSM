require 'json'
require 'ipaddr'
require 'set'

module FanoutHunt
  WINDOW = 300
  REPORTED_JA3 = %w[004556e859f3c26c5d19746b3a957c74 c199b43d41b470f8f68c5561f8f1ce3e 284deaeae14ea5ddc96c5d7e59855422].freeze

  # Indexes of one source's own values, so a baseline can leave them out without copying.
  def self.positions(sorted, removed)
    taken = Hash.new(0)
    removed.map do |value|
      index = sorted.bsearch_index { |item| item >= value } + taken[value]
      taken[value] += 1
      index
    end.sort
  end

  def self.pick(sorted, skipped, rank)
    skipped.each { |index| rank += 1 if index <= rank }
    sorted[rank]
  end

  def self.quantile(sorted, skipped, fraction)
    size = sorted.size - skipped.size
    return nil if size.zero?
    place = fraction * (size - 1)
    low = pick(sorted, skipped, place.floor)
    high = pick(sorted, skipped, place.ceil)
    low + (high - low) * (place - place.floor)
  end

  # Tukey's outer fence over what every other source did; nil without a baseline.
  def self.fence(sorted, skipped)
    low = quantile(sorted, skipped, 0.25)
    return nil unless low
    high = quantile(sorted, skipped, 0.75)
    high + 3 * (high - low)
  end

  def self.spread(sorted, skipped = [])
    middle = quantile(sorted, skipped, 0.5)
    return nil if middle.nil? || middle.zero?
    (quantile(sorted, skipped, 0.75) - quantile(sorted, skipped, 0.25)) / middle.to_f
  end

  def self.median(values)
    quantile(values.compact.sort, [], 0.5)
  end

  def self.run(records, local_nets, server_nets)
    inside = lambda do |nets|
      known = {}
      lambda { |address| known.fetch(address) { known[address] = nets.any? { |net| net.include?(address) } } }
    end
    local, server = inside.call(local_nets), inside.call(server_nets)
    encrypted = Set.new
    fingerprints = {}
    first_day = {}
    connections = []
    records.each do |record|
      unless record.key?('proto')
        next unless record['uid']
        encrypted << record['uid']
        fingerprints[record['uid']] = record['ja3'] if record['ja3']
        next
      end
      source, dest, stamp = record.values_at('id.orig_h', 'id.resp_h', 'ts')
      next unless source && dest && stamp
      next if local.call(source) || !local.call(dest)
      day = stamp.to_i / 86400
      first_day[source] = day if first_day[source].nil? || day < first_day[source]
      next unless record['proto'] == 'tcp' && server.call(dest)
      connections << [source, dest, stamp.to_i / WINDOW, record['orig_bytes'], record['resp_bytes'], record['duration'], record['uid'], record['service'].to_s.split(',').include?('ssl')]
    end
    connections.select! { |connection| connection[7] || encrypted.include?(connection[6]) }

    nested = lambda { Hash.new { |table, key| table[key] = Hash.new { |inner, name| inner[name] = [] } } }
    rates = Hash.new { |table, key| table[key] = Hash.new { |inner, name| inner[name] = Hash.new(0) } }
    sent = nested.call
    received = nested.call
    groups = Hash.new { |table, key| table[key] = [] }
    connections.each do |connection|
      source, dest, bucket, out, back = connection
      rates[dest][source][bucket] += 1
      sent[dest][source] << out if out
      received[dest][source] << back if back
      groups[[source, bucket]] << connection
    end
    pooled = lambda { |table| table.transform_values { |sources| sources.values.flatten.sort } }
    rate_values = rates.transform_values { |sources| sources.values.flat_map(&:values).sort }
    sent_values = pooled.call(sent)
    received_values = pooled.call(received)
    reach = Hash.new { |table, key| table[key] = [] }
    groups.each { |(source, _), list| reach[source] << list.map { |connection| connection[1] }.uniq.size }
    reach_values = reach.values.flatten.sort

    hits = []
    groups.each do |(source, bucket), list|
      next unless first_day[source] == bucket * WINDOW / 86400
      targets = list.group_by { |connection| connection[1] }
      focus = targets.keys.select do |dest|
        limit = fence(rate_values[dest], positions(rate_values[dest], rates[dest][source].values))
        targets[dest].size > (limit || 0)
      end
      next if focus.empty?

      signals = []
      limit = fence(reach_values, positions(reach_values, reach[source]))
      signals << 'fan_out_then_focus' if limit && targets.size > limit && focus.size < targets.size
      uniform = focus.any? do |dest|
        mine = spread(targets[dest].map { |connection| connection[3] }.compact.sort)
        others = spread(sent_values[dest], positions(sent_values[dest], sent[dest][source]))
        mine && others && mine < others
      end
      signals << 'uniform_requests' if uniform
      outlier = focus.any? do |dest|
        limit = fence(received_values[dest], positions(received_values[dest], received[dest][source]))
        limit && targets[dest].map { |connection| connection[4] }.compact.max.to_i > limit
      end
      signals << 'response_outlier' if outlier
      next if signals.empty?

      burst = focus.flat_map { |dest| targets[dest] }
      hit = {hunt: 'new_source_burst', source: source, window: bucket * WINDOW, connections: list.size,
             destinations: targets.size, focus: focus.sort, signals: signals,
             request_bytes_median: median(burst.map { |connection| connection[3] }),
             response_bytes_median: median(burst.map { |connection| connection[4] }),
             response_bytes_max: burst.map { |connection| connection[4] }.compact.max,
             duration_median: median(burst.map { |connection| connection[5] })}
      seen = list.map { |connection| fingerprints[connection[6]] }.compact.uniq.sort
      hit[:ja3] = seen unless seen.empty?
      hit[:reported_ja3] = seen & REPORTED_JA3 unless (seen & REPORTED_JA3).empty?
      hits << hit
    end
    hits.sort_by { |hit| [-hit[:signals].size, -hit[:connections], hit[:source]] }.each { |hit| yield hit }
  end
end

if $PROGRAM_NAME == __FILE__
  nets = lambda { |value| value.split(',').map { |net| IPAddr.new(net) } }
  local = nets.call(ENV.fetch('LOCAL_NETS'))
  servers = nets.call(ENV.fetch('SERVER_NETS', ENV.fetch('LOCAL_NETS')))
  FanoutHunt.run(ARGF.each_line.lazy.reject { |line| line.strip.empty? }.map { |line| JSON.parse(line) }, local, servers) { |hit| puts JSON.generate(hit) }
end
