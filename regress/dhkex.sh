#	Placed in the Public Domain.

tid="DH key exchange via EVP_PKEY"

cp $OBJ/sshd_proxy $OBJ/sshd_proxy_bak
cp $OBJ/ssh_proxy $OBJ/ssh_proxy_bak

# DH algorithms to test
DH_KEXES="
	diffie-hellman-group1-sha1
	diffie-hellman-group14-sha1
	diffie-hellman-group14-sha256
	diffie-hellman-group16-sha512
	diffie-hellman-group18-sha512
	diffie-hellman-group-exchange-sha1
	diffie-hellman-group-exchange-sha256
"

# Filter to only those supported by this build
AVAILABLE=`${SSH} -Q kex`
TESTED=""
for k in $DH_KEXES; do
	echo "$AVAILABLE" | grep -q "^${k}$" && TESTED="$TESTED $k"
done

if [ -z "$TESTED" ]; then
	skip "no DH kex algorithms available"
fi

# Make server accept all key exchanges including DH
ALLKEX=`echo $AVAILABLE | tr ' ' ,`
echo "KexAlgorithms=$ALLKEX" >> $OBJ/sshd_proxy

for k in $TESTED; do
	verbose "dh kex $k"
	${SSH} -F $OBJ/ssh_proxy -o KexAlgorithms=$k x true
	if [ $? -ne 0 ]; then
		fail "ssh DH kex $k"
	fi
done

# Test that DH GEX works with multiple sequential connections
# (exercises key generation and cleanup paths)
for k in diffie-hellman-group-exchange-sha256; do
	echo "$AVAILABLE" | grep -q "^${k}$" || continue
	verbose "dh gex sequential: $k"
	for i in 1 2 3; do
		${SSH} -F $OBJ/ssh_proxy -o KexAlgorithms=$k x true
		if [ $? -ne 0 ]; then
			fail "ssh DH GEX sequential $k (iteration $i)"
		fi
	done
done

cp $OBJ/sshd_proxy_bak $OBJ/sshd_proxy
cp $OBJ/ssh_proxy_bak $OBJ/ssh_proxy
