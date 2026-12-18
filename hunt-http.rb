require 'json'
require 'ipaddr'
require 'set'

module HTTPHunts
  READER = /\Anorma\/\S+/i
  ENRICH = /\Aartex-enrich\/\S+/i
  CLIENTS = [ READER, /\AGo-http-client\/1\.1\z/, ENRICH, /spa-api-recon/i, /\Asqlmap\/1\.9/, /Fuzz Faster U Fool/, /Nmap Scripting Engine/, /HeadlessChrome/, /\Acurl\/7\.88\.1\z/, /\AWget\/1\.21\.3\z/, /\A(?:python-requests\/|Python-urllib\/3\.12)/ ].freeze
  STATIC = /\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|avif|mp4|webm)(?:\?|$)/i
  # Unit 42, 2026-11-11: an agent sends a burst of one to 14 requests about a second apart, then pauses
  # 25-31 seconds for the model, and replays identical sequences about 30 seconds apart.
  BURST_GAP = 3.0
  THINK = 24.0..32.0
  REPLAY = 25.0..35.0
  TIMING_CAP = 20_000

  # Splits one source's requests to one host into bursts separated by more than BURST_GAP seconds.
  def self.split_bursts(requests)
    groups = []
    requests.sort_by(&:first).each do |request|
      groups << [] if groups.empty? || request[0] - groups.last.last[0] > BURST_GAP
      groups.last << request
    end
    groups
  end

  # A run of at least five model-length pauses between short bursts that explore many paths. Pauses of
  # varying length separate an agent from a timer, and the paths separate it from a poller.
  def self.think_then_act(groups)
    run = [groups.first]
    groups.each_cons(2) do |previous, current|
      pause = current.first[0] - previous.last[0]
      if previous.size <= 14 && current.size <= 14 && THINK.cover?(pause)
        run << current
      else
        found = think_run(run)
        return found if found
        run = [current]
      end
    end
    think_run(run)
  end

  def self.think_run(run)
    return nil if run.size < 6
    pauses = run.each_cons(2).map { |previous, current| current.first[0] - previous.last[0] }
    mean = pauses.sum / pauses.size
    spread = Math.sqrt(pauses.sum { |pause| (pause - mean)**2 } / (pauses.size - 1))
    paths = run.flatten(1).map { |request| request[2] }.reject { |path| path.match?(STATIC) }.uniq
    return nil unless spread >= 0.5 && paths.size >= 8 && run.count { |burst| burst.size >= 2 } >= 3
    {start: run.first.first[0].to_i, cycles: pauses.size, distinct_paths: paths.size}
  end

  # The same sequence of at least three non-static requests sent in three consecutive bursts about 30 seconds
  # apart, where the sequence writes or is refused. A page that polls the same reads is left out.
  def self.replayed_sequence(groups)
    signatures = groups.map { |burst| [burst.first[0], burst.reject { |request| request[2].match?(STATIC) }] }
    signatures.each_cons(3) do |window|
      sequence = window.first[1].map { |request| request[1, 2] }
      next if sequence.size < 3 || window.any? { |_, other| other.map { |request| request[1, 2] } != sequence }
      next unless window.first[1].any? { |request| !%w[GET HEAD].include?(request[1]) || request[3].to_s.match?(/\A[45]\d\d\z/) }
      next unless window.each_cons(2).all? { |(first, _), (second, _)| REPLAY.cover?(second - first) }
      return {start: window.first[0].to_i, repeats: 3, requests: sequence.size}
    end
    nil
  end

  def self.run(records, local_nets)
    readers = {}
    clients = Hash.new { |table, key| table[key] = Set.new }
    rates = Hash.new { |table, key| table[key] = Hash.new(0) }
    bursts = {}
    timing = Hash.new { |table, key| table[key] = [] }
    records.each do |record|
      source = record['id.orig_h']
      host = (record['host'] || record['id.resp_h']).to_s.downcase
      next unless source && !host.empty? && record['ts'] && record['method']
      stamp = record['ts'].to_f
      agent = record['user_agent'].to_s
      minute = stamp.to_i / 60 * 60
      burst = bursts[[source, minute]] ||= [Set.new, 0, 0]
      path = record['uri'].to_s.split('?', 2).first
      burst[0].add(path) if path && !path.empty? && burst[0].size < 100
      burst[1] += 1 if record['status_code'].to_s.match?(/\A4\d\d\z/)
      burst[2] += 1 if READER.match?(agent) || ENRICH.match?(agent)
      key = [source, host]
      if READER.match?(agent) || ((ENRICH.match?(agent) || agent == 'Go-http-client/1.1') && record['method'] == 'GET')
        state = readers[key] ||= {}
        if READER.match?(agent)
          state[:invalid] = true if record['method'] != 'GET' || record['uri'].to_s.split('?', 2).first.to_s.match?(STATIC)
          state[:reader] = [state[:reader] || stamp, stamp].min
        else
          state[:enrich] = [state[:enrich] || stamp, stamp].min
        end
      end
      family = CLIENTS.index { |pattern| pattern.match?(agent) }
      if family && local_nets.none? { |network| network.include?(source) }
        clients[[source, stamp.to_i / 3600]].add(family)
      end
      rates[[source, host, stamp.to_i / 600]][stamp.to_i] += 1
      external = local_nets.none? { |network| network.include?(source) }
      timing[[source, host]] << [stamp, record['method'], path.to_s, record['status_code']] if external && timing[[source, host]].size < TIMING_CAP
    end
    timing.each do |(source, host), requests|
      groups = split_bursts(requests)
      next if groups.size < 3
      found = think_then_act(groups)
      yield({hunt: 'think_then_act', source: source, host: host}.merge(found)) if found
      found = replayed_sequence(groups)
      yield({hunt: 'replayed_sequence', source: source, host: host}.merge(found)) if found
    end
    bursts.each do |(source, minute), (paths, errors, defaults)|
      yield({hunt: 'reported_default_client', source: source, minute: minute, requests: defaults}) if defaults > 0
      yield({hunt: 'distinct_paths_and_client_errors', source: source, minute: minute, distinct_paths_at_least: 100, client_errors: errors}) if paths.size == 100 && errors >= 50
    end
    readers.each do |(source, host), state|
      next if !state[:reader] || state[:invalid]
      paired = state[:enrich] && (state[:enrich] - state[:reader]).abs <= 1800
      yield({hunt: paired ? 'reader_with_enrichment' : 'reader_only', source: source, host: host})
    end
    clients.each do |(source, hour), families|
      yield({hunt: 'toolchain_mix', source: source, hour: hour * 3600, families: families.size}) if families.size >= 3
    end
    windows = Hash.new { |table, key| table[key] = [] }
    rates.each do |(source, host, epoch), counts|
      next if counts.size < 480
      values = counts.values
      mean = values.sum.to_f / values.size
      deviation = Math.sqrt(values.sum { |value| (value - mean)**2 } / (values.size - 1))
      next unless deviation <= 0.8 && [[1.2,2.1,4],[4.0,5.2,10],[17.0,20.5,40]].any? { |low, high, max| mean.between?(low, high) && values.max <= max }
      windows[[source, host]] << epoch * 600
    end
    windows.each do |(source, host), epochs|
      epochs.sort.each_cons(2) do |first, second|
        next unless second - first < 7 * 86400
        yield({hunt: 'paced_requests', source: source, host: host, windows: [first, second]})
        break
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  networks = ENV.fetch('LOCAL_NETS', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128,fc00::/7').split(',').map { |net| IPAddr.new(net) }
  HTTPHunts.run(ARGF.each_line.lazy.reject { |line| line.strip.empty? }.map { |line| JSON.parse(line) }, networks) { |hit| puts JSON.generate(hit) }
end