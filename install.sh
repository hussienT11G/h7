# Hussien E-Sign installer for a-Shell (0.5.13 (45) · a-Shell 13)
#
#   curl -fsSL https://applejr.net/sideload/ashell/install.sh | sh
#
# Puts the esign command in ~/Documents/bin (a-Shell runs files there as
# commands) after checking its SHA-256, then starts it. a-Shell's $HOME
# can't be written; Documents can. This script doesn't change directory,
# since it runs in the terminal's own shell.
# esign (a-Shell 8 and newer) reads this file to update itself: it takes
# the first quoted esign-N-aN.py link on applejr.net and the first quoted
# 64-character SHA-256 below. Keep both quoted and in this order.
D="$HOME/Documents"
[ -d "$D" ] || D="$HOME"
mkdir -p "$D/bin" "$D/.hussien-esign" || exit 1
NEW="$D/.hussien-esign/esign.new"
rm -f "$NEW"
echo ""
echo "  E-Sign · Hussien for a-Shell"
echo "  Downloading the installer…"
# Time limits, so a download that stalls (Wi-Fi drops, a-Shell sent to the
# background) ends with a message instead of waiting forever.
curl -fsSL --retry 2 --connect-timeout 20 --max-time 120 -o "$NEW" "https://applejr.net/sideload/ashell/esign-45-a13.py" || { echo "  Could not reach applejr.net. Check Wi-Fi, keep a-Shell open, and run the command again."; exit 1; }
echo "  Checking the download…"
python3 -c "import hashlib,sys; sys.exit(0 if hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest() == sys.argv[2] else 1)" "$NEW" "65ded1c6f304c9644dbc789f80bfbfec3df0604ca513bdd3ce0949b43dc301e1" || { rm -f "$NEW"; echo "  The download was damaged. Run the command again."; exit 1; }
mv -f "$NEW" "$D/bin/esign" || exit 1
chmod 755 "$D/bin/esign" 2>/dev/null
echo "  Installed. Next time, just type: esign"
echo "  Starting the installer…"
python3 "$D/bin/esign"
