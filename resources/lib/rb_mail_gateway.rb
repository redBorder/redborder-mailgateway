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

require 'json'
require 'logger'
require 'net/http'
require 'openssl'
require 'uri'
require 'yaml'

# Code shared by the mail gateway scripts: the postfix content filter
# (rb_mail_dissection), the quarantine (rb_mail_quarantine) and the
# reputation cache sync (rb_sync_mail_cache). Chef writes their configuration
# to CONFIG_FILE (cookbook-rb-mailgateway).
module RbMailGateway
  CONFIG_FILE = '/etc/redborder/mailgateway.yml'.freeze

  # Redis databases of the local cache
  REDIS_DBS = { 'hash' => 0, 'url' => 1, 'ip' => 2, 'quarantine' => 3 }.freeze

  # Topic of the events sent to the manager through http2k
  TOPIC = 'rb_mail'.freeze

  # Type of every event of the mail gateway, as legacy logstash-filter-mailgw set it
  EVENT_TYPE = 'mail-gw'.freeze

  # Exit code of rb_mail_dissection when the mail has to stay in quarantine
  EXIT_QUARANTINE = 11

  # Scores of the cache with a special meaning
  SCORE_UNKNOWN = -1
  SCORE_WHITELIST = -2
  SCORE_BLACKLIST = -3
  SCORE_DROP = -4

  HTTP_TIMEOUT = 10

  # Chef adds the CA of the manager to them
  SYSTEM_CAS = '/etc/pki/tls/certs/ca-bundle.crt'.freeze

  module_function

  def config(file = CONFIG_FILE)
    @config ||= {}
    @config[file] ||= YAML.safe_load(File.read(file)) || {}
  end

  def logger(file)
    log = file.to_s.empty? ? Logger.new($stderr) : Logger.new(file)
    log.progname = File.basename($PROGRAM_NAME)
    log
  rescue SystemCallError
    Logger.new($stderr)
  end

  def redis(conf, db)
    require 'redis'
    r = conf['redis'] || {}
    Redis.new(host: r['host'] || '127.0.0.1', port: (r['port'] || 6379).to_i, db: REDIS_DBS.fetch(db),
              connect_timeout: 2, read_timeout: 5, write_timeout: 5)
  end

  # Chef creates a file for each service of the manager with a valid certificate
  def verify_certificate?(host)
    File.exist?("/etc/redborder/manager-tls/#{host}")
  end

  # Builds a Net::HTTP for the url
  def http_for(uri, timeout = HTTP_TIMEOUT)
    http = Net::HTTP.new(uri.host, uri.port)
    http.open_timeout = timeout
    http.read_timeout = timeout
    if uri.scheme == 'https'
      http.use_ssl = true
      if verify_certificate?(uri.host)
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.ca_file = SYSTEM_CAS
      else
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
      end
    end
    http
  end

  # Headers of the requests to rb-reputation (through nginx): it only answers
  # the registered gateways, by their sensor_uuid
  def reputation_headers(conf)
    { 'X-Sensor-UUID' => conf['sensor_uuid'].to_s }
  end

  # Sends the events to the manager through http2k
  # (https://http2k.<cdomain>/rbdata/<sensor_uuid>/rb_mail), one JSON per line.
  # Returns true when http2k accepted them.
  def send_events(conf, events, log)
    return true if events.empty?

    url = conf['http2k_url'].to_s
    if url.empty?
      log.warn('http2k_url is not set, the events are not sent')
      return false
    end

    uri = URI("#{url.chomp('/')}/#{TOPIC}")
    req = Net::HTTP::Post.new(uri.request_uri, 'Content-Type' => 'application/json')
    req.body = events.map(&:to_json).join("\n")
    res = http_for(uri).request(req)
    return true if res.is_a?(Net::HTTPSuccess)

    log.error("http2k answered #{res.code} to #{events.size} events: #{res.body.to_s.strip[0, 200]}")
    false
  rescue StandardError => e
    log.error("Cannot send #{events.size} events to http2k: #{e.class}: #{e.message}")
    false
  end

  # Event of an action of the quarantine (QUARANTINE_RELEASE or QUARANTINE_DROP),
  # which the manager uses to remove the mail from the quarantine list.
  def quarantine_event(conf, email_id, action)
    {
      'type' => EVENT_TYPE,
      'event_type' => 'mail',
      'timestamp' => Time.now.to_i,
      'sensor_uuid' => conf['sensor_uuid'],
      'sensor_name' => conf['sensor_name'],
      'email_id' => email_id,
      'action' => action,
    }
  end

  # Spool files of a mail, from its email_id (<sensor_uuid>_<local id>)
  def local_id(email_id)
    email_id.to_s.split('_').last
  end

  def mail_file(conf, email_id)
    File.join(conf['spool_dir'], "#{local_id(email_id)}.eml")
  end

  def envelope_file(conf, email_id)
    File.join(conf['spool_dir'], "#{local_id(email_id)}.env")
  end

  # The envelope that rb_mail_filter saved next to the mail: the sender in the
  # first line and one recipient per line after it.
  def read_envelope(file)
    return nil unless File.exist?(file)

    lines = File.readlines(file, chomp: true)
    { 'sender' => lines.first.to_s, 'recipients' => lines.drop(1).reject(&:empty?) }
  end
end
