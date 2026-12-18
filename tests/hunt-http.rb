require_relative '../hunt-http'

rows = []
def row(source, host, time, agent='fixture', uri='/')
  {'id.orig_h'=>source, 'host'=>host, 'ts'=>time, 'method'=>'GET', 'user_agent'=>agent, 'uri'=>uri}
end
%w[192.0.2.1 192.0.2.2 10.0.0.1].each do |source|
  rows << row(source,'example.test',1,'norma/0.4') << row(source,'example.test',1801,'Go-http-client/1.1') << row(source,'other.test',2500,'curl/7.88.1')
end
rows << row('192.0.2.2','example.test',2,'norma/0.4','/page.css?v=3')
rows << row('192.0.2.3','example.test',1,'norma/0.4') << row('192.0.2.3','example.test',1802,'Go-http-client/1.1')
[480,479].each do |seconds|
  [0,600].each do |start|
    seconds.times { |second| 2.times { rows << row("192.0.2.#{seconds-475}",'paced.test',start+second) } }
  end
end
hits = []
HTTPHunts.run(rows,[IPAddr.new('10.0.0.0/8')]) { |hit| hits << [hit[:source],hit[:hunt]] }
expected = [['192.0.2.1','reader_with_enrichment'],['10.0.0.1','reader_with_enrichment'],['192.0.2.3','reader_only'],['192.0.2.1','toolchain_mix'],['192.0.2.2','toolchain_mix'],['192.0.2.5','paced_requests']]
expected.concat(%w[192.0.2.1 192.0.2.2 10.0.0.1 192.0.2.3].map { |source| [source,'reported_default_client'] })
abort "Unexpected HTTP hunts: #{hits}" unless hits.sort == expected.sort
puts 'PASS: HTTP hunt windows, source/host keys and threshold controls'

cases = []
[[100,50],[99,50],[100,49],[1,100]].each_with_index do |(paths,errors), index|
  100.times do |number|
    cases << row("192.0.2.#{20+index}","host#{number%2}.test",59,'fixture',"/page/#{number%paths}?q=#{number}").merge('status_code'=>number<errors ? 404 : 200)
  end
end
cases << row('192.0.2.21','example.test',60,'fixture','/one-more').merge('status_code'=>404)
hits = []
HTTPHunts.run(cases,[]) { |hit| hits << hit }
abort "Unexpected path/error bursts: #{hits}" unless hits == [{hunt:'distinct_paths_and_client_errors',source:'192.0.2.20',minute:0,distinct_paths_at_least:100,client_errors:50}]

versions = [row('192.0.2.30','example.test',1,'norma/2.7'),row('192.0.2.30','example.test',2,'artex-enrich/3'),row('192.0.2.31','example.test',1,'notnorma/2'),row('192.0.2.32','example.test',1,'norma/')]
hits = []
HTTPHunts.run(versions,[]) { |hit| hits << hit }
abort "Unexpected versioned readers: #{hits}" unless hits == [{hunt:'reported_default_client',source:'192.0.2.30',minute:0,requests:2},{hunt:'reader_with_enrichment',source:'192.0.2.30',host:'example.test'}]
# Think-then-act and replayed sequences (Unit 42, 2026-11-11).
def agent(source, host, pauses, start = 1000)
  rows = []
  clock = start.to_f
  pauses.each_with_index do |pause, index|
    (index % 4 + 1).times do |step|
      rows << row(source, host, clock, 'fixture', "/api/v1/item#{index}/#{step}").merge('method' => 'GET', 'status_code' => 200)
      clock += 1
    end
    clock += pause - 1
  end
  rows
end
timing = []
timing.concat(agent('192.0.2.40', 'agent.test', [25, 28, 31, 26, 29, 27, 30]))
timing.concat(agent('192.0.2.41', 'timer.test', [30] * 7))
timing.concat(agent('10.0.0.50', 'agent.test', [25, 28, 31, 26, 29, 27, 30]))
[0, 26, 55, 81, 110, 137, 165, 192].each { |offset| timing << row('192.0.2.42', 'poll.test', 1000 + offset, 'fixture', '/status') }
attack = [['POST', '/api/login'], ['GET', '/api/me'], ['GET', '/api/token']]
{ '192.0.2.43' => [[0, 30, 61], 401], '192.0.2.44' => [[0, 30, 60], 200], '192.0.2.45' => [[0, 30, 80], 401] }.each do |source, (starts, status)|
  starts.each do |offset|
    attack.each_with_index do |(method, path), step|
      method = 'GET' if status == 200
      timing << row(source, 'replay.test', 2000 + offset + step * 0.5, 'fixture', path).merge('method' => method, 'status_code' => status)
    end
  end
end
hits = []
HTTPHunts.run(timing.shuffle(random: Random.new(1)), [IPAddr.new('10.0.0.0/8')]) { |hit| hits << hit if %w[think_then_act replayed_sequence].include?(hit[:hunt]) }
expected = [{hunt: 'think_then_act', source: '192.0.2.40', host: 'agent.test', start: 1000, cycles: 6, distinct_paths: 16},
            {hunt: 'replayed_sequence', source: '192.0.2.43', host: 'replay.test', start: 2000, repeats: 3, requests: 3}]
abort "Unexpected timing hunts: #{hits}" unless hits.sort_by(&:to_s) == expected.sort_by(&:to_s)
puts 'PASS: think-then-act and replayed-sequence hunts with timer, poller, local and read-only controls'
