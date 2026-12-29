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

# Copies the scores of rb-reputation (hash, url and ip) into the local redis
# cache that rb_mail_dissection reads. A systemd timer runs it with
# --incremental: each cache asks for the changes since the release it saved,
# and does a full sync the first time, or when rb-reputation does not know
# that release any more (404).
#
# Exit codes: 0 ok, 1 wrong options, 10 cannot get the data, 11 cannot save it.

require 'optparse'
require "#{ENV['RBLIB'] || '/usr/lib/redborder/lib'}/rb_mail_gateway"

class SyncMailCache
  TYPES = %w(hash url ip).freeze
  RELEASE_KEY = 'release'.freeze

  def initialize(conf, url)
    @conf = conf
    @url = url.chomp('/')
    @log = RbMailGateway.logger(conf['sync_log_file'])
  end

  def clean
    TYPES.each do |type|
      @log.info("Cleaning the #{type} cache")
      redis(type).flushdb
    end
  end

  def fullsync
    save(TYPES.to_h { |t| [t, get("total/#{t}")] })
  end

  def incremental(revision = nil)
    TYPES.each do |type|
      release = (revision || redis(type).get(RELEASE_KEY)).to_s
      data = release.empty? ? nil : get("incremental/#{release}/#{type}", not_found: nil)
      if data.nil?
        @log.info(release.empty? ? "The #{type} cache has no release: full sync" :
                    "rb-reputation does not know release #{release} of the #{type} cache: full sync")
        data = get("total/#{type}")
      end
      save(type => data)
    end
  end

  private

  def redis(type)
    @redis ||= {}
    @redis[type] ||= RbMailGateway.redis(@conf, type)
  end

  # With not_found:, a 404 answer gives that value instead of an error.
  def get(path, **opts)
    uri = URI("#{@url}/#{path}")
    res = RbMailGateway.http_for(uri, 120).request(Net::HTTP::Get.new(uri.request_uri, RbMailGateway.reputation_headers(@conf)))
    return opts[:not_found] if opts.key?(:not_found) && res.is_a?(Net::HTTPNotFound)
    raise "#{uri.path} answered #{res.code}" unless res.is_a?(Net::HTTPSuccess)

    JSON.parse(res.body)
  rescue StandardError => e
    @log.error("Cannot get #{path} from rb-reputation: #{e.message}")
    warn "Cannot get #{path} from rb-reputation: #{e.message}"
    exit 10
  end

  def save(data)
    data.each_key do |type|
      entries = Array(data.dig(type, 'data'))
      r = redis(type)
      r.pipelined do |p|
        entries.each do |entry|
          next if entry[type].nil? || entry['score'].nil?

          p.set(entry[type], entry['score'].to_i)
        end
        p.set(RELEASE_KEY, data[type]['last_release']) unless data.dig(type, 'last_release').nil?
      end
      @log.info("#{entries.size} #{type} scores saved")
    end
  rescue StandardError => e
    @log.error("Cannot save the scores in the local cache: #{e.message}")
    warn "Cannot save the scores in the local cache: #{e.message}"
    exit 11
  end
end

options = {}
parser = OptionParser.new do |opts|
  opts.banner = 'Usage: rb_sync_mail_cache (-f | -i [-r REV] | -c) [-u URL]'
  opts.on('-u', '--url URL', 'rb-reputation url (default reputation_url of the configuration)') { |v| options[:url] = v }
  opts.on('-c', '--cleandbs', 'Flush the hash, url and ip caches') { options[:clean] = true }
  opts.on('-f', '--fullsync', 'Get the whole remote cache') { options[:full] = true }
  opts.on('-i', '--incremental', 'Get the changes since the saved release') { options[:incremental] = true }
  opts.on('-r', '--revision REV', 'Get the changes since this release (with --incremental)') { |v| options[:revision] = v }
  opts.on('--config FILE', "Configuration (default #{RbMailGateway::CONFIG_FILE})") { |v| options[:config] = v }
  opts.on('-h', '--help', 'Show this help') do
    puts opts
    exit 0
  end
end

begin
  parser.parse!
rescue OptionParser::ParseError => e
  warn e.message
  exit 1
end

if options[:full] && options[:incremental]
  warn 'Use --fullsync or --incremental, not both'
  exit 1
end
unless options[:full] || options[:incremental] || options[:clean]
  warn parser.banner
  exit 1
end

conf = RbMailGateway.config(options[:config] || RbMailGateway::CONFIG_FILE)
url = options[:url] || conf['reputation_url'].to_s
if url.empty? && (options[:full] || options[:incremental])
  warn 'There is no rb-reputation url: use --url or set reputation_url'
  exit 1
end

sync = SyncMailCache.new(conf, url)
sync.clean if options[:clean]
sync.fullsync if options[:full]
sync.incremental(options[:revision]) if options[:incremental]
puts 'Done.'
