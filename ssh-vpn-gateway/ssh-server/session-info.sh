#!/bin/bash
LOG_FILE="/var/log/ssh_vpn_sessions.log"
mkdir -p "$(dirname "$LOG_FILE")"

RED='\033[0;31m'; YELLOW='\033[0;33m'; GREEN='\033[0;32m'
BLUE='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

trap '' SIGINT SIGTSTP
trap 'trap - SIGINT SIGTSTP; 
      end_time=$(date +%s);
      duration=$((end_time - start_time));
      h=$((duration/3600)); m=$((duration%3600/60)); s=$((duration%60));
      echo "LOGOUT | User:$user | Duration:${h}h ${m}m ${s}s | Time:$(date "+%Y-%m-%d %H:%M:%S")" >> "$LOG_FILE";
      exit 0' EXIT

show_info() {
  start_time=$(date +%s)
  login_time=$(date '+%Y-%m-%d %H:%M:%S')
  ip4=$(echo $SSH_CONNECTION | awk '{print $1}')
  ip6=$(echo $SSH_CLIENT | awk '{print $1}')
  user=$(whoami)

  clear
  echo -e "${BOLD}${GREEN}==============================================${RESET}"
  echo -e "${BOLD}${BLUE} Welcome to SSH VPN Gateway${RESET}"
  echo -e "${BOLD}${GREEN}==============================================${RESET}"
  echo -e "${BOLD} User:${RESET}   $user"
  echo -e "${BOLD} IPv4:${RESET}   ${ip4:-N/A}"
  echo -e "${BOLD} IPv6:${RESET}   ${ip6:-N/A}"
  echo -e "${BOLD} Login:${RESET}  $login_time"
  echo -e "${BOLD}${GREEN}----------------------------------------------${RESET}"

  echo "LOGIN | User:$user | IPv4:${ip4:-N/A} | IPv6:${ip6:-N/A} | Time:$login_time" >> "$LOG_FILE"

  while true; do
    now=$(date +%s)
    diff=$((now - start_time))
    h=$((diff/3600)); m=$((diff%3600/60)); s=$((diff%60))
    color=$GREEN
    ((diff > 300)) && color=$YELLOW
    ((diff > 900)) && color=$RED
    blocks=$(( (diff / 20) % 20 ))
    bar=$(printf "%-${blocks}s" "#" | tr " " "#")
    pad=$(printf "%-$((20-blocks))s" "")
    printf "\\r${color}Connected for: %02d:%02d:%02d  [%-20s]${RESET}" $h $m $s "$bar$pad"
    sleep 20
  done
}

case $- in
  *i*) show_info ;;
esac
