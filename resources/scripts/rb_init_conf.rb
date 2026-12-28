#!/usr/bin/env ruby

# Run initial server configuration from /etc/redborder/rb_init_conf.yml
# 1. Set hostname + cdomain
# 2. Configure network (on-premise only)
# 3. Configure dns (on-premise only)
# 4. Create serf configuration files
#
# note: Don't calculate encrypt_key

require 'yaml'
require 'ipaddr'
require 'netaddr'
require 'system/getifaddrs'
require 'json'
require "getopt/std"
require File.join(ENV['RBLIB'].nil? ? '/usr/lib/redborder/lib' : ENV['RBLIB'],'rb_config_utils.rb')

RBETC = ENV['RBETC'].nil? ? '/etc/redborder' : ENV['RBETC']
INITCONF="#{RBETC}/rb_init_conf.yml"

def local_tty_warning_wizard
  puts "[!] Error: This device must be configured under local tty"
  exit 1
end

opt = Getopt::Std.getopts("hrf")
if opt["h"]
  printf "rb_init_conf [-r] \n"
  printf "    -r                -> register sensor with manager\n"
  printf "    -f                -> force configure in non local tty\n"
  exit 1
end

# Run the wizard only in local tty
local_tty_warning_wizard unless Config_utils.is_local_tty or opt["f"]

init_conf = YAML.load_file(INITCONF)

# The Mail-Gateway is only registered to a manager: the proxy mode of older
# wizards needed a gatewaycp-sensor role that the manager does not have
if init_conf['registration_mode'] == "proxy"
  puts "Error: the proxy registration mode is not supported. Run rb_setup_wizard to register the Mail-Gateway to a manager."
  exit 1
end

webui_host = init_conf['webui_host']

webui_user = init_conf['webui_user']

webui_pass = init_conf['webui_pass']

gateway_node_name = init_conf['gateway_node_name']
cdomain = init_conf['cdomain']
manager_fingerprint = init_conf['manager_fingerprint']

network = init_conf['network']

management_interface = init_conf['network']['management_interface'] if init_conf['network'] && init_conf['network']['management_interface']

# Create file with bash env variables
open("/etc/redborder/rb_init_conf.conf", "w") { |f|
  f.puts "#REBORDER ENV VARIABLES"
}

# Set cdomain file
File.open("/etc/redborder/cdomain", "w") { |f| f.puts "#{cdomain}" }

####################
# Set NETWORK      #
####################

unless network.nil? # network will not be defined in cloud deployments

  # Disable and stop NetworkManager
  system('systemctl disable NetworkManager &> /dev/null')
  system('systemctl stop NetworkManager &> /dev/null')

  # Enable network service
  system('systemctl enable network &> /dev/null')
  system('systemctl start network &> /dev/null')

  # Configure DNS
  unless network['dns'].nil?
    begin
      Config_utils.write_dns_config(network['dns'])
    rescue ArgumentError
      p err_msg = "Invalid DNS Address. Please review #{INITCONF} file"
      exit 1
    end
  end

  # Delete old segmetns
  files_to_delete = []

  #
  # Construct files_to_delete array
  #
  list_net_conf = Dir.entries("/etc/sysconfig/network-scripts/").select {|f| !File.directory? f}
  list_net_conf.each do |netconf|
    next unless netconf.start_with?"ifcfg-b" # We only need the bridges
    bridge = netconf.gsub("ifcfg-","")
  end

  #
  # Remove bridges and delete related files
  #
  files_to_delete.each do |iface_path_file|
    # Get the interface name from the file path
    iface = iface_path_file.split("/").last.gsub("ifcfg-","")
    # Put the interface down
    puts "Stopping dev #{iface} .."
    system("ip link set dev #{iface} down")

    # If the interface is also a bridge we delete with ip link del
    # TODO: Check if with checking that start with b is enough to know if is a bridge
    if iface.start_with?"b"
      puts "Deleting dev bridge #{iface}"
      system("ip link del #{iface}")
    end

    # Remove the files from /etc/sysconfig/network-scripts directory
    File.delete(iface_path_file) if File.exist?(iface_path_file)
  end

  # Configure NETWORK
  begin
    Config_utils.write_interfaces_config(network['interfaces'], management_interface)
  rescue ArgumentError => e
    p err_msg = "#{e.message}. Please review #{INITCONF} file"
    exit 1
  end

  # Restart network
  puts "Restarting the network.."
  Config_utils.restart_network
end

# TODO: check network connectivity. Try to resolve packages.redborder.com

unless Config_utils.has_internet?
  puts "[!] Error: Trying to resolv packages.redborder.com failed. Please check your network settings or contact your system administrator."
  exit 1
end

##############################
# Accept chef-client license #
##############################
system('chef-client &>/dev/null')

####################
# Set UTC timezone #
####################

system("timedatectl set-timezone UTC")
# TODO
#system("ntpdate pool.ntp.org")

#Firewall rules
if !network.nil? #Firewall rules are not needed in cloud environments

  # Add rules here

  # Reload firewalld configuration
  #system("firewall-cmd --reload &>/dev/null")

end

# Upgrade system
system('yum install systemd -y')

#system('systemctl start chef-client &>/dev/null') unless opt["r"]
#TODO: check if needed: rm -f /boot/initrd*kdump.*
system('service kdump start')

############################
# Register to the manager  #
############################
if opt["r"]
  begin
    RbManagerTls.check!(webui_host, manager_fingerprint)
  rescue RbManagerTls::Error => e
    puts "Error: the sensor has not been registered. #{e.message}"
    exit 1
  end
  Config_utils.update_chef_roles
  system("sudo hostnamectl set-hostname #{gateway_node_name}")
  Config_utils.ensure_log_file_exists
  system("echo 'Sensor #{gateway_node_name} association in progress...' > #{Config_utils.log_file}")
  system("/usr/lib/redborder/scripts/rb_associate_sensor.rb -u #{webui_user} -p #{webui_pass} -i #{Config_utils.get_ip_address} -m #{webui_host} #{manager_fingerprint.to_s.empty? ? '' : "-F #{RbManagerTls.normalize(manager_fingerprint)}"} >> #{Config_utils.log_file} 2>&1")
  if $?.exitstatus == 0
    Config_utils.hook_hosts(webui_host, cdomain)
    Config_utils.replace_chef_server_url(cdomain)
    
    system("sed -i '/webui_pass/d' #{INITCONF}")
    puts "Sensor registered to the manager, please wait..."
    puts "You can see logs in #{Config_utils.log_file}"
    system("/usr/lib/redborder/bin/rb_register_finish.sh >> #{Config_utils.log_file} 2>&1")
    puts "Registration and configuration finished!"
  else
    
    puts "Error: Sensor association failed with exit status #{$?.exitstatus}."
    puts "Please review #{INITCONF} file or network configuration..."
    puts "See \"#{Config_utils.log_file}\" for more details."
  end
end
