#!/usr/bin/env ruby
#######################################################################
# Copyright (c) 2026 ENEO Tecnologia S.L.
# This file is part of redBorder.
# redBorder is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
# redBorder is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
# You should have received a copy of the GNU Affero General Public License
# along with redBorder. If not, see <http://www.gnu.org/licenses/>.
#######################################################################

# Analyses a mail of the gateway (called by rb_mail_filter.sh from postfix).
#
# It checks the sender against the white and black lists, and the attachments
# (sha256), the urls and the source ip against the reputation (local redis
# cache filled by rb_sync_mail_cache, and the rb-reputation api if
# cache_query_method says so). Unknown attachments are uploaded to the malware
# bucket (mdata/input/<sha256>) to be analysed in the manager.
#
# The result is sent to the manager through http2k (topic rb_mail): one event
# for the mail and one for each recipient and attachment or url, which Vortex
# (mailgw pipeline) enriches and sends to rb_mail_post and rb_malware_post.
#
# Exit codes: 0 deliver the mail, 11 keep it in quarantine, 1 error.

require 'digest'
require 'ipaddr'
require 'optparse'
require 'time'
require "#{ENV['RBLIB'] || '/usr/lib/redborder/lib'}/rb_mail_gateway"

class MailDissection
  include RbMailGateway

  MEGABYTE = 1024 * 1024

  URL_REGEX = %r{(?i)\b(?:https?://)?(?:www\.)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*(?:\.(?:com|net|org|gov|edu|mil|int|eu|biz|info|name|museum|coop|aero|xxx|idv|pro|cat|jobs|mobi|travel|tel|asia|post|geo|kid|store|web|app|site|online|art|firm|shop)))(?:/\S*)?\b}
  HTTP_URL_REGEX = %r{https?://[^ \f\n\r\t\v\p{Z}<"]+}

  # File sizes as legacy logstash-filter-mailgw grouped them for druid
  SIZE_RANGES = [
    [1024, '<1kB'], [MEGABYTE, '1kB-1MB'], [10 * MEGABYTE, '1MB-10MB'], [50 * MEGABYTE, '10MB-50MB'],
    [100 * MEGABYTE, '50MB-100MB'], [500 * MEGABYTE, '100MB-500MB'], [1024 * MEGABYTE, '500MB-1GB'],
  ].freeze

  def initialize(mail_path, client_ip, conf)
    @conf = conf
    @dconf = conf['dissection'] || {}
    @log = RbMailGateway.logger(conf['log_file'])
    @mail_path = mail_path
    @client_ip = client_ip
    @local_id = File.basename(mail_path, '.eml')
    @email_id = "#{conf['sensor_uuid']}_#{@local_id}"
    @redis = {}
  end

  def run
    require 'mail'
    @mail = Mail.read(@mail_path)
    envelope = RbMailGateway.read_envelope(File.join(File.dirname(@mail_path), "#{@local_id}.env")) || {}

    info = mail_info(envelope)
    files = []
    urls = []
    ips = []

    info['list_type'] = sender_list(info['email_sender'])
    if info['list_type'].nil?
      query_types = Array(@dconf['cache_query_type'])
      files = check_attachments(info) if query_types.include?('hash')
      urls = check_urls(info) if query_types.include?('url')
      ips = check_ip(info) if query_types.include?('ip')
    end

    dirty = (files + urls + ips).any? { |o| o[:dirty] }
    quarantine = dirty || info['list_type'] == 'blacklist'
    info['action'] = quarantine ? 'QUARANTINE' : 'FORWARD'
    info['files'] = files.size
    info['urls'] = urls.size

    to_quarantine(info) if quarantine
    RbMailGateway.send_events(@conf, events(info, files, urls, ips), @log)
    @log.info("#{@email_id} - #{info['action']} from <#{info['email_sender']}>, #{files.size} files, #{urls.size} urls#{" (#{info['list_type']})" if info['list_type']}")

    quarantine ? RbMailGateway::EXIT_QUARANTINE : 0
  rescue StandardError => e
    @log.error("#{@email_id} - #{e.class}: #{e.message}")
    @log.debug(e.backtrace.join("\n"))
    1
  end

  private

  def mail_info(envelope)
    sender = envelope['sender'].to_s
    sender = Array(@mail.from).first.to_s if sender.empty?
    recipients = Array(envelope['recipients'])
    recipients = Array(@mail.destinations) if recipients.empty?

    {
      'type' => RbMailGateway::EVENT_TYPE,
      'event_type' => 'mail',
      'sensor_name' => @conf['sensor_name'],
      'sensor_uuid' => @conf['sensor_uuid'],
      'sensor_ip' => @conf['sensor_ip'],
      'email_id' => @email_id,
      'subject' => @mail.subject.to_s,
      'email_sender' => clean_address(sender),
      'email_destinations' => recipients.map { |r| clean_address(r) }.uniq,
      'timestamp' => (@mail.date ? @mail.date.to_time.to_i : Time.now.to_i),
      'headers' => @mail.header.fields.map { |f| "#{f.name}: #{f.value}" }.join("\n")[0, 8192],
      # The address of the SMTP client: the one of the Exchange header can be forged
      # by the sender, so it is only checked as one more address (original_src)
      'src' => @client_ip.to_s,
      'original_src' => original_ip,
      'dst' => @conf['relay_host'].to_s,
    }
  end

  def clean_address(addr)
    addr.to_s.tr('<>', '').strip.downcase
  end

  # Client address that Exchange Online keeps when it relays the mail, only from
  # the headers (never the body) and only if it is an address. Anybody can add
  # this header: it never replaces the address of the SMTP client.
  def original_ip
    ip = @mail.header['X-MS-Exchange-CrossPremises-OriginalClientIPAddress']&.value.to_s.strip
    ip = @mail.header.raw_source.to_s[/^X-MS-Exchange-CrossPremises-OriginalClientIPAddress:[ \t]*(\S+)/i, 1].to_s if ip.empty?
    ip = ip.delete_prefix('[').delete_suffix(']')
    IPAddr.new(ip)
    ip
  rescue IPAddr::Error, ArgumentError
    nil
  end

  def sender_list(sender)
    sender_conf = @dconf['sender'] || {}
    return 'whitelist' if listed?(sender_conf['whitelist'], sender)
    return 'blacklist' if listed?(sender_conf['blacklist'], sender)

    nil
  end

  # Entries of the lists, as the webui saves them: {email:, description:, ...}
  def listed?(list, sender)
    Array(list).any? do |entry|
      email = entry.is_a?(Hash) ? (entry['email'] || entry[:email]) : entry
      email.to_s.downcase == sender
    end
  end

  def redis(db)
    @redis[db] ||= RbMailGateway.redis(@conf, db)
  end

  def query_method
    @dconf['cache_query_method'].to_s
  end

  def local_score(db, key)
    return nil unless query_method.include?('local')

    value = redis(db).get(key)
    value&.to_i
  rescue StandardError => e
    @log.warn("#{@email_id} - local cache (#{db}): #{e.message}")
    nil
  end

  def cache_score(db, key, score)
    redis(db).set(key, score)
  rescue StandardError => e
    @log.warn("#{@email_id} - cannot save #{db} #{key} in the local cache: #{e.message}")
  end

  # rb-reputation api (cache_query_method api, api+, local+api). For files,
  # POST /status (finish: true once analysed) is polled up to detained_timeout,
  # as legacy did; any error ends the wait. Then /query gives the score, with
  # process agile, or complete with api+. Returns [score, uploaded].
  def remote_score(db, key)
    return [nil, nil] unless query_method.include?('api')

    url = @conf['reputation_url'].to_s
    return [nil, nil] if url.empty?

    query_timeout = @dconf['query_timeout'].to_i.clamp(1, 600)
    wait_analysis(url, key) if db == 'hash'
    process = query_method == 'api+' ? 'complete' : 'agile'
    result = reputation_post(url, 'query', { db => key, 'process' => process, 'timeout' => "#{query_timeout}S" },
                             query_timeout + 5)
    result = Array(result).first || {}
    [result['score']&.to_i, (db == 'hash' ? result['uploaded'] : nil)]
  rescue StandardError => e
    @log.warn("#{@email_id} - reputation (#{db}): #{e.class}: #{e.message}")
    [nil, nil]
  end

  def wait_analysis(url, hash)
    deadline = Time.now.to_i + @dconf['detained_timeout'].to_i
    while Time.now.to_i < deadline
      status = reputation_post(url, 'status', { 'hash' => hash }, 10)
      break unless status.is_a?(Hash) && status['finish'] == false

      sleep 5
    end
  rescue StandardError => e
    @log.info("#{@email_id} - reputation status of #{hash}: #{e.message}")
  end

  def reputation_post(url, path, body, timeout)
    uri = URI("#{url.chomp('/')}/#{path}")
    headers = { 'Content-Type' => 'application/json' }.merge(RbMailGateway.reputation_headers(@conf))
    req = Net::HTTP::Post.new(uri.request_uri, headers)
    req.body = body.to_json
    res = RbMailGateway.http_for(uri, timeout).request(req)
    raise "#{path} answered #{res.code}" unless res.is_a?(Net::HTTPSuccess)

    JSON.parse(res.body)
  end

  def score_of(db, key)
    score = local_score(db, key)
    uploaded = nil
    if score.nil?
      score, uploaded = remote_score(db, key)
      cache_score(db, key, score) unless score.nil?
    end
    [score, uploaded]
  end

  # Status of an object from its score, as legacy rb_mail_dissection did:
  # unknown objects (no score) are marked as in analysis (-1) and are clean;
  # -2 (whitelist) and scores up to the threshold are clean; -3 (blacklist),
  # -4 (dropped by a filter) and scores over the threshold are dirty.
  def status(db, key, score)
    threshold = (@dconf['score'] || 100).to_i
    st = { score: score, unknown: false, dirty: false, new: false }
    if score.nil?
      cache_score(db, key, RbMailGateway::SCORE_UNKNOWN)
      st[:score] = RbMailGateway::SCORE_UNKNOWN
      st[:unknown] = true
      st[:new] = true
    elsif score == RbMailGateway::SCORE_UNKNOWN
      st[:unknown] = true
    elsif score == RbMailGateway::SCORE_WHITELIST || score.between?(0, threshold)
      st[:listed] = 'whitelist' if score == RbMailGateway::SCORE_WHITELIST
    else
      st[:listed] = 'blacklist' if score == RbMailGateway::SCORE_BLACKLIST
      st[:dirty] = true
    end
    st
  end

  def status_name(st)
    return st[:filter] if st[:filter]
    return 'DIRTY' if st[:dirty]
    return 'UNKNOWN' if st[:unknown]

    'CLEAN'
  end

  def update_list_type(info, st)
    info['list_type'] = st[:listed] if st[:listed] && info['list_type'] != 'blacklist'
  end

  # Action of the first file type of the configuration that matches the
  # content ({offset, content (hex bytes), action (filter|drop), msg}), or
  # default_file_action ('filter': analyse, 'ignore': skip) if none matches.
  def filetype_action(data)
    Array(@dconf['filetype']).each do |ft|
      bytes = [ft['content'].to_s.delete(' ')].pack('H*')
      next if bytes.empty?

      offset = ft['offset'].to_i
      return [ft['action'].to_s, ft['msg'].to_s] if data.byteslice(offset, bytes.bytesize) == bytes
    end
    [(@dconf['default_file_action'] || 'filter').to_s, nil]
  end

  def size_limit(key)
    ((@dconf['size'] || {})[key] || 0).to_f * MEGABYTE
  end

  def size_range(size)
    SIZE_RANGES.each { |limit, name| return name if size < limit }
    '>1GB'
  end

  def check_attachments(info)
    @mail.attachments.filter_map do |attachment|
      data = attachment.decoded
      sha = Digest::SHA256.hexdigest(data)
      action, msg = filetype_action(data)
      next nil if action == 'ignore'

      file_limit = size_limit('file')
      s3_limit = size_limit('s3')
      size_filtered = file_limit.positive? && data.bytesize >= file_limit

      if action == 'drop' || size_filtered
        st = status('hash', sha, RbMailGateway::SCORE_DROP)
        st[:filter] = action == 'drop' ? 'FILETYPE_FILTER' : 'SIZE_FILTER'
        uploaded = true
      else
        score, uploaded = score_of('hash', sha)
        st = status('hash', sha, score)
        st[:filter] = 'SIZE_S3_FILTER' if s3_limit.positive? && data.bytesize >= s3_limit
      end
      update_list_type(info, st)

      upload(sha, data) if (st[:new] || uploaded == false) && st[:filter].nil?
      @log.info("#{@email_id} - file #{attachment.filename} #{sha} #{status_name(st)} (score #{st[:score]}#{", #{msg}" if msg})")

      { kind: 'hash', hash: sha, name: attachment.filename.to_s, size: data.bytesize,
        score: st[:score], status: status_name(st), dirty: st[:dirty] }
    rescue StandardError => e
      @log.error("#{@email_id} - attachment #{attachment.filename}: #{e.message}")
      nil
    end
  end

  # The full http(s) urls of the text, and the bare domains (example.com/path)
  # that are not in one of them. URL_REGEX only captures the domain.
  def urls_of(text)
    full = text.scan(HTTP_URL_REGEX).filter_map do |u|
      uri = URI.parse(u.sub(/[.,;:!?)\]}'>]+\z/, ''))
      uri.is_a?(URI::HTTP) && uri.host ? uri : nil
    rescue URI::InvalidURIError
      nil
    end
    hosts = full.map { |uri| uri.host.downcase.sub(/\Awww\./, '') }
    domains = text.scan(URL_REGEX).flatten.map(&:downcase).uniq.reject do |domain|
      hosts.any? { |host| host == domain || host.end_with?(".#{domain}") }
    end
    (full.map(&:to_s) + domains.map { |domain| "http://#{domain}" }).uniq
  end

  def mail_text
    parts = @mail.multipart? ? @mail.all_parts.reject(&:attachment?) : [@mail]
    parts.map { |p| p.decoded.to_s rescue '' }.join("\n").scrub
  end

  def check_urls(info)
    max = (@dconf['max_urls'] || 100).to_i
    urls_of(mail_text).first(max).map do |url|
      score, = score_of('url', url)
      st = status('url', url, score)
      update_list_type(info, st)
      { kind: 'url', url: url, score: st[:score], status: status_name(st), dirty: st[:dirty] }
    end
  end

  # The address of the SMTP client and, as one more, the one of the Exchange
  # header: either dirty makes the mail dirty. The header (that the sender can
  # forge) can make the verdict worse, never better: its whitelist does not count.
  def check_ip(info)
    client = info['src'].to_s
    [client, info['original_src'].to_s].reject(&:empty?).uniq.map do |ip|
      score, = score_of('ip', ip)
      st = status('ip', ip, score)
      update_list_type(info, st) if ip == client || st[:listed] == 'blacklist'
      { kind: 'ip', ip: ip, score: st[:score], status: status_name(st), dirty: st[:dirty] }
    end
  end

  def upload(sha, data)
    s3 = @conf['s3'] || {}
    if s3['access_key_id'].to_s.empty? || s3['endpoint'].to_s.empty?
      @log.warn("#{@email_id} - no S3 credentials, file #{sha} is not uploaded")
      return
    end

    require 'aws-sdk-s3'
    endpoint = s3['endpoint'].to_s
    endpoint = "https://#{endpoint}" unless endpoint.match?(%r{\Ahttps?://})
    client = Aws::S3::Client.new(
      endpoint: endpoint, region: s3['region'] || 'us-east-1', force_path_style: true,
      access_key_id: s3['access_key_id'], secret_access_key: s3['secret_access_key'],
      ssl_verify_peer: RbMailGateway.verify_certificate?(URI(endpoint).host), ssl_ca_bundle: RbMailGateway::SYSTEM_CAS,
      http_open_timeout: 10, http_read_timeout: 60
    )
    client.put_object(bucket: s3['bucket'] || 'malware', key: "mdata/input/#{sha}", body: data)
    @log.info("#{@email_id} - file #{sha} uploaded to s3")
  rescue StandardError => e
    @log.error("#{@email_id} - cannot upload #{sha} to s3: #{e.class}: #{e.message}")
  end

  def to_quarantine(info)
    record = {
      'timestamp' => Time.now.to_i,
      'email_sender' => info['email_sender'],
      'email_destinations' => info['email_destinations'],
      'subject' => info['subject'],
      'files' => info['files'],
      'urls' => info['urls'],
    }
    redis('quarantine').set(@email_id, record.to_json)
  rescue StandardError => e
    # The mail stays in the spool; the quarantine timeout of the next day can not see it
    @log.error("#{@email_id} - cannot save the mail in the quarantine list: #{e.message}")
  end

  # The mail event and, for each recipient, one event per attachment and url
  # with the fields of the rb_malware datasource.
  def events(info, files, urls, ips)
    base = info.reject { |k, _| %w(headers email_destinations event_type files urls).include?(k) }
    # The worst score of the addresses (the client and the Exchange header)
    ip_score = (ips.find { |i| i[:dirty] } || ips.first)&.dig(:score)
    base['ip_probe_score'] = ip_score unless ip_score.nil?
    base['application_id_name'] = 'smtp'
    base['status'] = info['action']

    objects = []
    info['email_destinations'].each do |rcpt|
      files.each do |f|
        objects << base.merge('event_type' => 'file', 'email_destination' => rcpt, 'hash' => f[:hash],
                              'file_name' => f[:name], 'file_size' => size_range(f[:size]),
                              'hash_probe_score' => f[:score], 'object_status' => f[:status])
      end
      urls.each do |u|
        objects << base.merge('event_type' => 'url', 'email_destination' => rcpt, 'url' => u[:url],
                              'url_probe_score' => u[:score], 'object_status' => u[:status])
      end
    end
    ([info] + objects).map(&:compact)
  end
end

options = {}
parser = OptionParser.new do |opts|
  opts.banner = 'Usage: rb_mail_dissection <mail file> [--ip client_ip] [--config file]'
  opts.on('-i', '--ip IP', 'Address of the SMTP client') { |v| options[:ip] = v }
  opts.on('-c', '--config FILE', "Configuration (default #{RbMailGateway::CONFIG_FILE})") { |v| options[:config] = v }
  opts.on('-h', '--help', 'Show this help') do
    puts opts
    exit 0
  end
end
parser.parse!

if ARGV.empty? || !File.exist?(ARGV[0])
  warn parser.banner
  exit 1
end

begin
  conf = RbMailGateway.config(options[:config] || RbMailGateway::CONFIG_FILE)
rescue StandardError => e
  warn "Cannot load the configuration: #{e.message}"
  exit 1
end

exit MailDissection.new(ARGV[0], options[:ip], conf).run
