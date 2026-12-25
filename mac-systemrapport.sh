#!/bin/bash

# midlertidig fil for rapport
REPORT_FILE=$(mktemp)

echo "=== SYSTEMRAPPORT (macOS) ===" > "$REPORT_FILE"
echo "Tid: $(date '+%Y-%m-%d %H:%M:%S')" >> "$REPORT_FILE"
echo "Maskinnavn: $(scutil --get ComputerName)" >> "$REPORT_FILE"
echo "Bruker: $(whoami)" >> "$REPORT_FILE"
echo "macOS-versjon: $(sw_vers -productVersion)" >> "$REPORT_FILE"
echo "Systemtype: $(uname -m)" >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== MASKINVARE ===" >> "$REPORT_FILE"
system_profiler SPHardwareDataType | grep -E 'Model|Chip|Processor|Cores|Memory' >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== DISK ===" >> "$REPORT_FILE"
# på nyere macOS er "/" bare systemdelen, brukerdata ligger på et eget volum
DATA_VOLUME=/System/Volumes/Data
[ -d "$DATA_VOLUME" ] || DATA_VOLUME=/
df -h "$DATA_VOLUME" | tail -n 1 | awk '{print "Diskbruk: " $3 " brukt av " $2 " (" $5 " brukt)"}' >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== BATTERI ===" >> "$REPORT_FILE"
pmset -g batt | grep "%" | sed -E 's/.*[^0-9]([0-9]+%); *([^;]*).*/Batteristatus: \1 (\2)/' >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== NETTVERK ===" >> "$REPORT_FILE"
networksetup -listallhardwareports | awk -F': ' '/^Hardware Port/ {port=$2} /^Device/ {print $2 "|" port}' |
while IFS='|' read -r device port; do
    address=$(ipconfig getifaddr "$device" 2>/dev/null) && echo "$port ($device): $address"
done >> "$REPORT_FILE"
scutil --dns | awk '/nameserver\[/ {print "DNS: " $3}' | sort -u >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== PROSESSORBRUK (TOP 3) ===" >> "$REPORT_FILE"
ps -Ao %cpu,command | sort -nr | head -n 3 >> "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== TJENESTER MED PROBLEM ===" >> "$REPORT_FILE"
# kolonnene er PID, siste avslutningskode og navn, "-" betyr at tjenesten ikke har kjørt
launchctl list | awk 'NR > 1 && $2 != "0" && $2 != "-" {print "Avsluttet med kode " $2 ": " $3}' | head -n 5 >> "$REPORT_FILE"

# vis GUI med AppleScript (monospaced)
osascript <<EOF
tell application "Terminal"
    activate
    do script "cat '$REPORT_FILE'; echo; echo 'Rapporten er ferdig. Trykk ENTER for å lukke.'; read"
end tell
EOF

# gi Terminal tid til å vise rapporten før filen slettes
sleep 15
rm "$REPORT_FILE"
