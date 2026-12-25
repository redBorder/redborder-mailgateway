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

# Manages the mails that rb_mail_dissection kept in quarantine: lists them,
# releases them (delivers them to their recipients) or drops them. The webui
# runs it through redborder-hub (cookbook-rb-hub-satellite, mail_quarantine_*
# commands) and a systemd timer drops the mails older than the timeout.
# Each release or drop is sent to the manager, which removes the mail from the
# quarantine list of the webui.

require 'fileutils'
require 'open3'
require 'optparse'
require "#{ENV['RBLIB'] || '/usr/lib/redborder/lib'}/rb_mail_gateway"

class MailQuarantine
  SENDMAIL = '/usr/sbin/sendmail'.freeze
  EMAIL_ID_REGEX = /\A[0-9a-zA-Z-]+_[0-9]+\z/

  def initialize(conf, json)
    @conf = conf
    @json = json
    @log = RbMailGateway.logger(conf['quarantine_log_file'])
    @redis = RbMailGateway.redis(conf, 'quarantine')
  end

  def list
    mails = @redis.keys('*').sort.map do |id|
      record = parse(@redis.get(id))
      record.merge('email_id' => id, 'in_spool' => File.exist?(RbMailGateway.mail_file(@conf, id)))
    end
    if @json
      puts JSON.pretty_generate(mails)
    else
      printf("%-50s %-25s %s\n", 'Mail ID', 'Time', 'Sender')
      mails.each do |m|
        printf("%-50s %-25s %s\n", m['email_id'], Time.at(m['timestamp'].to_i).utc, m['email_sender'])
      end
    end
    true
  end

  def release(ids)
    apply(ids, 'QUARANTINE_RELEASE', 'released') { |id| deliver(id) }
  end

  def drop(ids)
    apply(ids, 'QUARANTINE_DROP', 'removed') { |_id| true }
  end

  # Drops the mails that have been in quarantine for more than days
  def timeout(days)
    limit = Time.now.to_i - (days.to_i * 86_400)
    old = @redis.keys('*').select { |id| parse(@redis.get(id))['timestamp'].to_i < limit }
    @log.info("Dropping #{old.size} mails older than #{days} days") unless old.empty?
    old.empty? ? report({}) : drop(old)
  end

  private

  # Legacy kept only the timestamp, rb_mail_dissection keeps a JSON
  def parse(value)
    return {} if value.nil?

    data = JSON.parse(value)
    data.is_a?(Hash) ? data : { 'timestamp' => data.to_i }
  rescue JSON::ParserError
    { 'timestamp' => value.to_i }
  end

  def resolve(ids)
    keys = @redis.keys('*')
    return keys if ids.include?('all')

    ids
  end

  def apply(ids, action, verb)
    keys = @redis.keys('*')
    results = {}
    events = []
    resolve(ids).each do |id|
      unless id.match?(EMAIL_ID_REGEX) && keys.include?(id)
        results[id] = { 'ok' => true, 'message' => "#{id} does not exist in quarantine." }
        next
      end

      ok = yield(id)
      if ok
        remove(id)
        events << RbMailGateway.quarantine_event(@conf, id, action)
        results[id] = { 'ok' => true, 'message' => "#{id} was #{verb} succesfully." }
        @log.info("#{id} was #{verb}")
      else
        results[id] = { 'ok' => false, 'message' => "#{id} was NOT #{verb}" }
        @log.error("#{id} was NOT #{verb}")
      end
    end
    RbMailGateway.send_events(@conf, events, @log)
    report(results)
  end

  def remove(id)
    FileUtils.rm_f([RbMailGateway.mail_file(@conf, id), RbMailGateway.envelope_file(@conf, id)])
    @redis.del(id)
  end

  # Gives the mail back to postfix with its original envelope (the content
  # filter only runs on mail that comes by smtp, so it is not analysed again)
  def deliver(id)
    mail = RbMailGateway.mail_file(@conf, id)
    unless File.exist?(mail)
      @log.error("#{id}: #{mail} does not exist")
      return false
    end

    envelope = RbMailGateway.read_envelope(RbMailGateway.envelope_file(@conf, id))
    cmd = if envelope && !envelope['recipients'].empty?
            [SENDMAIL, '-G', '-i', '-f', envelope['sender'], '--', *envelope['recipients']]
          else
            [SENDMAIL, '-G', '-i', '-t']
          end
    _out, err, status = Open3.capture3(*cmd, stdin_data: File.binread(mail), binmode: true)
    @log.error("#{id}: sendmail failed: #{err.strip}") unless status.success?
    status.success?
  end

  def report(results)
    if @json
      puts JSON.generate(results)
    else
      results.each_value { |r| puts r['message'] }
    end
    results.values.all? { |r| r['ok'] }
  end
end

options = { ids: [] }
parser = OptionParser.new do |opts|
  opts.banner = 'Usage: rb_mail_quarantine (-l | -r -m IDS | -d -m IDS | -t DAYS) [--json]'
  opts.on('-l', '--list', 'List the mails in quarantine') { options[:action] = :list }
  opts.on('-r', '--release', 'Release (deliver) the mails') { options[:action] = :release }
  opts.on('-d', '--drop', 'Drop the mails') { options[:action] = :drop }
  opts.on('-m', '--mails IDS', Array, "Mail ids, comma separated, or 'all'") { |v| options[:ids] = v }
  opts.on('-t', '--timeout DAYS', Integer, 'Drop the mails older than DAYS days') do |v|
    options[:action] = :timeout
    options[:days] = v
  end
  opts.on('-j', '--json', 'Print the result as JSON') { options[:json] = true }
  opts.on('-c', '--config FILE', "Configuration (default #{RbMailGateway::CONFIG_FILE})") { |v| options[:config] = v }
  opts.on('-h', '--help', 'Show this help') do
    puts opts
    exit 0
  end
end

begin
  parser.parse!
rescue OptionParser::ParseError => e
  warn e.message
  warn parser.banner
  exit 1
end

if options[:action].nil? || (%i(release drop).include?(options[:action]) && options[:ids].empty?)
  warn parser.banner
  exit 1
end

begin
  quarantine = MailQuarantine.new(RbMailGateway.config(options[:config] || RbMailGateway::CONFIG_FILE), options[:json])
  ok = case options[:action]
       when :list then quarantine.list
       when :release then quarantine.release(options[:ids])
       when :drop then quarantine.drop(options[:ids])
       when :timeout then quarantine.timeout(options[:days])
       end
  exit(ok ? 0 : 1)
rescue StandardError => e
  warn "rb_mail_quarantine: #{e.class}: #{e.message}"
  exit 1
end
