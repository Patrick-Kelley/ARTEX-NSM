require_relative '../hunt-fanout'

DAY = 86400
random = Random.new(20261209)
serial = 0
rows = []
conn = lambda do |source, dest, time, sent, received, service: 'ssl'|
  serial += 1
  row = {'ts'=>time, 'uid'=>"C#{serial}", 'id.orig_h'=>source, 'id.resp_h'=>dest, 'id.resp_p'=>443, 'proto'=>'tcp', 'orig_bytes'=>sent, 'resp_bytes'=>received, 'duration'=>0.4}
  row['service'] = service if service
  rows << row
  row
end
web = (1..9).map { |host| "198.51.100.#{host}" }

# A week of ordinary visitors: one to four connections each, varied requests and page sizes.
7.times do |day|
  60.times do |visitor|
    source = "203.0.113.#{visitor + 1}"
    start = day * DAY + 600 * visitor
    random.rand(1..4).times { |index| conn.call(source, web[(visitor + day) % 9], start + index, random.rand(1500..9000), random.rand(2000..200000)) }
  end
  # Established clients of one busy service open about twenty connections every few minutes.
  12.times do |client|
    6.times do |round|
      random.rand(15..25).times { |index| conn.call("203.0.113.#{200 + client}", '198.51.100.20', day * DAY + 3600 * round + index, random.rand(1800..2400), random.rand(5000..9000)) }
    end
  end
end

incident = 6 * DAY + 43200
# Command execution: nine servers in the first minute, then 102 connections to two of them.
uids = []
web.first(7).each_with_index { |dest, index| 2.times { |again| uids << conn.call('192.0.2.200', dest, incident + 5 * index + again, 2000 + random.rand(-20..20), 7300, service: nil)['uid'] } }
102.times do |index|
  size = index == 60 ? 4_770_000 : (index % 10 == 9 ? 42_000 : 7300 + random.rand(-600..600))
  uids << conn.call('192.0.2.200', web[7 + index % 2], incident + 60 + (index * 1.7).to_i, 2000 + random.rand(-20..20), size, service: nil)['uid']
end
uids.each_with_index { |uid, index| rows << {'ts'=>incident, 'uid'=>uid, 'version'=>'TLSv13', 'server_name'=>'example.test', 'ja3'=>index.even? ? '004556e859f3c26c5d19746b3a957c74' : 'c199b43d41b470f8f68c5561f8f1ce3e'} }
# Key test: seventeen connections in 64 seconds to one server, narrow responses.
17.times { |index| conn.call('192.0.2.201', web[4], incident + 600 + index * 4, 1800 + random.rand(-10..10), random.rand(5900..7000)) }
# A quiet server with two earlier visitors: the burst must not raise its own baseline.
conn.call('203.0.113.250', '198.51.100.30', DAY, 2000, 6000)
conn.call('203.0.113.251', '198.51.100.30', 3 * DAY, 6000, 90000)
40.times { |index| conn.call('192.0.2.206', '198.51.100.30', incident + 900 + index * 5, 1900 + random.rand(-10..10), random.rand(5900..7000)) }

# Controls: seen on an earlier day, local, ordinary volume, a rate normal for that server, and not TLS.
conn.call('192.0.2.202', web[4], 2 * DAY, 1800, 6000)
17.times { |index| conn.call('192.0.2.202', web[4], incident + 1200 + index * 4, 1800 + random.rand(-10..10), random.rand(5900..7000)) }
17.times { |index| conn.call('10.0.0.5', web[4], incident + 1800 + index * 4, 1800, 6000) }
3.times { |index| conn.call('192.0.2.203', web[0], incident + 2400 + index, 1800, 6000) }
17.times { |index| conn.call('192.0.2.204', '198.51.100.20', incident + 3000 + index * 4, 1800 + random.rand(-10..10), random.rand(5900..7000)) }
17.times { |index| conn.call('192.0.2.205', web[4], incident + 3600 + index * 4, 1800, 6000, service: 'http') }

nets = [IPAddr.new('198.51.100.0/24'), IPAddr.new('10.0.0.0/8')]
hits = []
FanoutHunt.run(rows, nets, nets) { |hit| hits << hit }
found = hits.map { |hit| [hit[:source], hit[:signals], hit[:connections], hit[:destinations], hit[:focus]] }
expected = [['192.0.2.200', %w[fan_out_then_focus uniform_requests response_outlier], 116, 9, %w[198.51.100.8 198.51.100.9]],
            ['192.0.2.206', %w[uniform_requests], 40, 1, %w[198.51.100.30]],
            ['192.0.2.201', %w[uniform_requests], 17, 1, %w[198.51.100.5]]]
abort "Unexpected fan-out hunt results: #{found}" unless found == expected
first = hits.first
abort "Unexpected burst context: #{first}" unless first[:response_bytes_max] == 4_770_000 && first[:response_bytes_median].between?(6700, 7900) && first[:request_bytes_median].between?(1980, 2020) && first[:reported_ja3] == %w[004556e859f3c26c5d19746b3a957c74 c199b43d41b470f8f68c5561f8f1ce3e] && !hits.last.key?(:ja3)
puts 'PASS: new-source burst hunt, learned per-destination limits and suppression controls'
