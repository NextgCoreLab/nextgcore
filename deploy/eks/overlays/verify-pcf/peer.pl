#!/usr/bin/perl
# Everything around one PCF, for verify-pcf: the NRF, the UDR, the AMF and the UE behind it, on the
# loopback of one pod. It starts the PCF of the image itself, for each case. Core Perl only
# (perl-base), so it runs in the stock PCF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   pcf=PATH           the PCF (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration and log (/tmp/verify-pcf)
#   sbi=, metrics=PORT of the PCF (7813, 9090)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the PCF does not start or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (pcf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-pcf',
    sbi => 7813, metrics => 9090,
    map { split /=/, $_, 2 } @rest);

# perl-base has no Time::HiRes, so on Linux it is a system call.
my $clock_gettime = { 'Linux x86_64' => 228, 'Linux aarch64' => 113 }->{ join ' ', (POSIX::uname())[0, 4] };
require Time::HiRes unless $clock_gettime;
sub now() { # seconds, as a fraction
    return Time::HiRes::time() unless $clock_gettime;
    my $t = "\0" x 16;
    syscall $clock_gettime, 0, $t;
    my ($secs, $nanos) = unpack 'qq', $t;
    return $secs + $nanos / 1e9;
}

my $pcf; # its process ID
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; if ($pcf) { kill KILL => $pcf; waitpid $pcf, 0 } $? = $rc }

# --- JSON (RFC 8259), what the PCF sends ----------------------------------------------------------
sub json {
    my ($text) = @_;
    my $v = eval { local $_ = $text // ''; pos = 0; value() };
    return $v;
}
sub string {
    /\G"((?:[^"\\]|\\.)*)"/gc or die 'no string';
    my $s = $1;
    $s =~ s{\\(u(....)|.)}{ defined $2 ? chr hex $2 : { n => "\n", t => "\t", r => "\r", b => "\b", f => "\f" }->{$1} // $1 }ge;
    return $s;
}
sub value {
    /\G\s+/gc;
    if (/\G\{\s*/gc) {
        my %o;
        until (/\G\s*\}/gc) { my $k = string(); /\G\s*:/gc or die; $o{$k} = value(); /\G\s*,\s*/gc }
        return \%o;
    }
    if (/\G\[\s*/gc) {
        my @a;
        until (/\G\s*\]/gc) { push @a, value(); /\G\s*,\s*/gc }
        return \@a;
    }
    return string() if /\G(?=")/gc;
    return $1 if /\G(-?\d[\d.eE+-]*)/gc;
    return { true => 1, false => 0, null => undef }->{$1} if /\G(true|false|null)/gc;
    die 'no JSON';
}
sub text { # a Perl value as JSON; \N makes a number or a literal of a string
    my ($v) = @_;
    return '{' . join(',', map { "\"$_\":" . text($v->{$_}) } sort keys %$v) . '}' if ref $v eq 'HASH';
    return '[' . join(',', map { text($_) } @$v) . ']' if ref $v eq 'ARRAY';
    return $$v if ref $v;
    return $v =~ /^(?:0|-?[1-9]\d{0,8})$/ ? $v : "\"$v\"";
}

# --- HTTP/2 (RFC 9113) with HPACK (RFC 7541), over cleartext with prior knowledge -----------------
my @STATIC = map { [split /=/, $_, 2] } split ' ', ':authority= :method=GET :method=POST :path=/ '
    . ':path=/index.html :scheme=http :scheme=https :status=200 :status=204 :status=206 :status=304 '
    . ':status=400 :status=404 :status=500 accept-charset= accept-encoding=gzip,deflate accept-language= '
    . 'accept-ranges= accept= access-control-allow-origin= age= allow= authorization= cache-control= '
    . 'content-disposition= content-encoding= content-language= content-length= content-location= '
    . 'content-range= content-type= cookie= date= etag= expect= expires= from= host= if-match= '
    . 'if-modified-since= if-none-match= if-range= if-unmodified-since= last-modified= link= location= '
    . 'max-forwards= proxy-authenticate= proxy-authorization= range= referer= refresh= retry-after= '
    . 'server= set-cookie= strict-transport-security= transfer-encoding= user-agent= vary= via= '
    . 'www-authenticate=';
# The Huffman code is canonical: the length of each symbol's code says it all.
my %HUFFMAN;
{
    my $lengths = 'mw|||||||x~||~||||||||~|||||||||fjjlmfhkjjhkhfffeeefffffffghofljmfgggggggggggggggggggggghghmsmnfoefefefffeggfffefgfeefgggggoknm|tvttvvvwvwwwwwxwxxvwxwwwwuvwvwwxvutvvwwuwvvxuvwwuuvuwvwwtvvvwvvwzztsvwvyzzz{{zxysuz{{z{xuuzz|{{{txtuvuuwvvyyxxzwz{zz{{{{{|{{{{{z';
    my ($code, $length) = (0, 0);
    for my $s (sort { substr($lengths, $a, 1) cmp substr($lengths, $b, 1) || $a <=> $b } 0 .. 255) {
        my $l = ord(substr $lengths, $s, 1) - 96;
        $code <<= $l - $length;
        $length = $l;
        $HUFFMAN{ sprintf "%0${l}b", $code++ } = chr $s;
    }
}
sub integer { # DATA PREFIX: the integer at the front of $$data, which it takes off
    my ($data, $prefix) = @_;
    my $max = 2**$prefix - 1;
    my $n = $max & ord substr $$data, 0, 1, '';
    return $n if $n < $max;
    for (my $shift = 0; ; $shift += 7) {
        my $b = ord substr $$data, 0, 1, '';
        $n += ($b & 127) << $shift;
        return $n unless $b & 128;
    }
}
sub literal {
    my ($data) = @_;
    my $huffman = 128 & ord $$data;
    my $s = substr $$data, 0, integer($data, 7), '';
    return $s unless $huffman;
    my ($out, $code) = ('', '');
    for (split //, unpack 'B*', $s) {
        $code .= $_;
        if (defined $HUFFMAN{$code}) { $out .= $HUFFMAN{$code}; $code = '' }
    }
    return $out;
}
sub headers { # CONNECTION BLOCK -> { name => value }
    my ($c, $block) = @_;
    my ($table, %h) = $c->{table} //= [];
    while (length $block) {
        my $b = ord $block;
        if ($b & 128) {
            my $n = integer(\$block, 7);
            my $f = $n <= 61 ? $STATIC[$n - 1] : $table->[$n - 62];
            $h{ $f->[0] } = $f->[1];
        }
        elsif (($b & 0xE0) == 0x20) { integer(\$block, 5) }
        else {
            my $keep = $b & 64;
            my $n = integer(\$block, $keep ? 6 : 4);
            my $name = !$n ? literal(\$block) : ($n <= 61 ? $STATIC[$n - 1] : $table->[$n - 62])->[0];
            my $value = literal(\$block);
            $h{$name} = $value;
            next unless $keep;
            unshift @$table, [$name, $value];
            my $size = 0;
            for my $i (0 .. $#$table) {
                $size += 32 + length($table->[$i][0]) + length $table->[$i][1];
                if ($size > 4096) { $#$table = $i - 1; last }
            }
        }
    }
    return \%h;
}
sub block { # headers, as literals
    my $b = '';
    while (my ($k, $v) = splice @_, 0, 2) {
        $b .= "\0" . chr(length $k) . $k . (length $v < 127 ? chr length $v : "\x7F" . chr(128 | (length($v) - 127) & 127) . chr((length($v) - 127) >> 7)) . $v;
    }
    return $b;
}
sub frame { my ($type, $flags, $stream, $data) = @_; return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data }
# No more frames than 16384 octets, and windows that never close.
my $OPEN = frame(4, 0, 0, pack 'nN', 4, 0x7FFFFFFF) . frame(8, 0, 0, pack 'N', 0x7FFF0000);
sub message { my ($stream, $body, @headers) = @_;
    return frame(1, 4, $stream, block(@headers)) . join '', map { frame(0, 0, $stream, $_) } ($body =~ /(.{1,16000})/gs);
}

my (%listener, %connection); # by file number
my %role; # NAME => { port, answer => sub (REQUEST) -> [STATUS, BODY, HEADERS...] or undef, no answer }
my @seen; # the requests of the PCF: { role, at, method, path, json, part, headers }
sub seen { my ($role, $path, $since) = @_;
    return grep { $_->{role} eq $role && $_->{at} >= ($since // 0) && $_->{path} =~ $path } @seen;
}

sub role {
    my ($name, $answer) = @_;
    if (!$role{$name}) {
        my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Listen => 256, Proto => 'tcp') || stop("no listener: $!");
        $role{$name} = { name => $name, port => $s->sockport, socket => $s };
        $listener{ fileno $s } = $role{$name};
    }
    $role{$name}{answer} = $answer;
}
sub at { return "http://127.0.0.1:$role{$_[0]}{port}" }

sub parts { # HEADERS BODY -> the JSON, and { Content-ID => data }
    my ($h, $body) = @_;
    my ($type) = $h->{'content-type'} // '';
    return (json($body), {}) unless $type =~ /^multipart.*boundary="?([^";]+)/i;
    my ($json, %part);
    for (split /(?:^|\r\n)--\Q$1\E(?:--)?(?:\r\n|$)/, $body) {
        my ($head, $data) = split /\r\n\r\n/, $_, 2;
        next unless defined $data;
        if ($head =~ /^content-id:\s*<?([^\s>]+)/im) { $part{$1} = $data }
        $json //= json($data) if $head =~ /^content-type:\s*application\/(?:\S+\+)?json/im;
    }
    return ($json, \%part);
}

sub respond { my ($c, $stream, $status, $body, @headers) = @_;
    return unless $connection{ fileno $c->{socket} // -1 }; # the PCF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the PCF, or the answer to one of ours
    my ($c, $stream) = @_;
    my $s = delete $c->{stream}{$stream};
    my ($json, $part) = parts($s->{headers}, $s->{body});
    if ($c->{call}) {
        @{ $c->{call} }{qw(status json part headers done)} = ($s->{headers}{':status'}, $json, $part, $s->{headers}, now);
        return hang_up($c);
    }
    my $r = { role => $c->{role}{name}, at => now, method => $s->{headers}{':method'},
        path => $s->{headers}{':path'}, json => $json, part => $part, headers => $s->{headers}, c => $c, stream => $stream };
    push @seen, $r;
    my $answer = $c->{role}{answer}->($r);
    respond($c, $stream, @$answer) if $answer;
}

sub hang_up { my ($c) = @_; delete $connection{ fileno $c->{socket} }; close $c->{socket} }

sub on_tcp {
    my ($c) = @_;
    my $n = sysread $c->{socket}, $c->{in}, 65536, length $c->{in};
    if (!$n) {
        $c->{call}{done} //= now if $c->{call};
        return hang_up($c);
    }
    if ($c->{role} && !$c->{greeted}) {
        return if length $c->{in} < 24;
        substr $c->{in}, 0, 24, '';
        $c->{greeted} = 1;
        syswrite $c->{socket}, $OPEN;
    }
    while (length $c->{in} >= 9) {
        my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', $c->{in};
        my $length = $high << 16 | $low;
        last if length $c->{in} < 9 + $length;
        my $data = substr $c->{in}, 9, $length;
        substr $c->{in}, 0, 9 + $length, '';
        if ($type == 4 && !($flags & 1)) { syswrite $c->{socket}, frame(4, 1, 0, '') }
        elsif ($type == 6 && !($flags & 1)) { syswrite $c->{socket}, frame(6, 1, 0, $data) }
        elsif ($type == 3) { delete $c->{stream}{$stream} }
        elsif ($type == 0 || $type == 1 || $type == 9) {
            my $s = $c->{stream}{$stream} //= { body => '', block => '' };
            if ($type != 9 && $flags & 8) { my $pad = ord substr $data, 0, 1, ''; substr $data, -$pad, $pad, '' if $pad }
            substr $data, 0, 5, '' if $type == 1 && $flags & 0x20;
            if ($type) {
                $s->{block} .= $data;
                $s->{end} = $flags & 1 if $type == 1;
                next unless $flags & 4;
                $s->{headers} = { %{ $s->{headers} || {} }, %{ headers($c, $s->{block}) } };
                $s->{block} = '';
            }
            else { $s->{body} .= $data; $s->{end} = $flags & 1 }
            if ($s->{end}) { complete($c, $stream); return unless $connection{ fileno $c->{socket} // -1 } }
        }
    }
}

my ($SBI, $METRICS) = @arg{qw(sbi metrics)};
sub call { # METHOD PATH BODY PARTS -> the call; `answer` waits for it
    my ($method, $path, $body, %part) = @_;
    $path = $1 if $path =~ m{^http://[^/]+(/.*)};
    my $type = $method ne 'PATCH' ? 'application/json' : $path =~ /policyauthorization/ ? 'application/merge-patch+json' : 'application/json-patch+json';
    $body = defined $body ? text($body) : '';
    if (%part) {
        $type = 'multipart/related; boundary=verify';
        $body = join "\r\n", '--verify', 'Content-Type: application/json', '', $body,
            (map { ('--verify', 'Content-Type: application/vnd.3gpp.5gnas', "Content-Id: $_", '', $part{$_}) } sort keys %part),
            "--verify--\r\n";
    }
    my $call = { at => now };
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI, Proto => 'tcp') or return { %$call, done => now };
    my $c = $connection{ fileno $s } = { socket => $s, in => '', call => $call };
    my $out = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . $OPEN . message(1, $body, ':method', $method, ':scheme', 'http',
        ':path', $path, ':authority', "127.0.0.1:$SBI", length $body ? ('content-type', $type, 'content-length', length $body) : ());
    syswrite $s, $out . frame(0, 1, 1, '');
    return $call;
}
sub answer { my ($call, $secs) = @_; run($secs // 30, sub { $call->{done} }); $call->{status} //= 'none'; return $call }
sub ask { return answer(call(@_)) }

# --- the loop -------------------------------------------------------------------------------------
sub run { # SECS UNTIL: wait SECS, or until UNTIL is true
    my ($secs, $until) = @_;
    my $end = now + $secs;
    while (1) {
        return 1 if $until && $until->();
        my $left = $end - now;
        return 0 if $left <= 0;
        my $bits = '';
        vec($bits, $_, 1) = 1 for keys %listener, keys %connection;
        next unless select($bits, undef, undef, $left < 0.1 ? $left : 0.1) > 0;
        for my $fd (keys %connection) { on_tcp($connection{$fd}) if $connection{$fd} && vec $bits, $fd, 1 }
        for my $fd (keys %listener) {
            next unless vec $bits, $fd, 1;
            my $s = $listener{$fd}{socket}->accept or next;
            $connection{ fileno $s } = { socket => $s, in => '', role => $listener{$fd} };
        }
    }
}

# --- the PCF --------------------------------------------------------------------------------------
my $state; # the PCF's state file, if it is to have one
my $log_from; # where the log of the PCF that runs begins, after those of the PCFs before it in this case
sub start { # [YAML [ENVIRONMENT]]: more of the PCF's configuration
    my ($more, %env) = (@_, @_ ? () : '');
    stop("something listens on port $SBI") if listening();
    mkdir $arg{dir};
    open my $f, '>', "$arg{dir}/pcf.yaml" or stop("$arg{dir}: $!");
    print $f "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: $SBI\n    client:\n      nrf:\n        - uri: ", at('nrf'), "\n$more";
    close $f;
    unlink "$arg{dir}/pcf.log" unless defined $log_from;
    $log_from = -s "$arg{dir}/pcf.log" // 0;
    $pcf = fork // stop("fork: $!");
    if (!$pcf) {
        delete $ENV{$_} for grep { /^(PCF|DB_|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        # T3501 is one second here, and so is the first of the waits before a parked command.
        %ENV = (%ENV, NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
            PCF_METRICS_PORT => $METRICS, NEXTGCORE_METRICS_BIND => '127.0.0.1', PCF_T3501_SECS => 1, %env);
        $ENV{NEXTGCORE_PCF_STATE_FILE} = $state if $state;
        open STDOUT, '>>', "$arg{dir}/pcf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{pcf} } $arg{pcf}, '-c', "$arg{dir}/pcf.yaml" or POSIX::_exit(127);
    }
    run(30, sub { waitpid($pcf, POSIX::WNOHANG()) == 0 or stop('the PCF ended'); seen('nrf', qr{/nf-instances/}) && listening() })
        || stop('the PCF did not start');
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }

# --- the NFs around it ----------------------------------------------------------------------------
my $VISITED = { mcc => \'"262"', mnc => \'"01"' }; # the UEs are of 001-01 and roam
my %SERVICE = (AMF => ['namf-comm', 'namf-evts'], UDR => ['nudr-dr']);
role(nrf => sub { my ($r) = @_;
    return [201, $r->{json}] if $r->{method} eq 'PUT';
    return [204] if $r->{method} ne 'GET';
    my ($type) = $r->{path} =~ /target-nf-type=(\w+)/;
    my $names = $SERVICE{ $type // '' } or return [200, { validityPeriod => 60, nfInstances => [] }];
    return [200, { validityPeriod => 60, nfInstances => [{ nfInstanceId => '6b1d7e3c-0000-4000-8000-0000000028' . sprintf('%02d', length $names->[0]),
        nfType => $type, nfStatus => 'REGISTERED', ipv4Addresses => ['127.0.0.1'], nfServices => [map { { serviceInstanceId => $_, serviceName => $_,
            scheme => 'http', nfServiceStatus => 'REGISTERED', ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{ lc $type }{port} }] } } @$names] }] }];
});

my $dnn = 'internet'; # of the one URSP rule in the UDR; undef: the UDR answers 500
my $am = {}; # the AmPolicyData in the UDR
my $GOLD = "  policy:\n    am_categories: [{ category: gold, rfsp: 7 }]\n";
role(udr => sub { my ($r) = @_;
    return [201, $r->{json}, 'location', at('udr') . '/nudr-dr/v2/policy-data/subs-to-notify/1'] if $r->{method} eq 'POST';
    return [200, {}] if $r->{path} =~ m{/subs-to-notify/}; # it holds what it has confirmed
    return [200, $am] if $r->{path} =~ m{/policy-data/ues/[^/]+/am-data};
    return [200, { rfspIndex => 1 }] if $r->{path} =~ m{/provisioned-data/am-data}; # which is for the UDM
    return [200, { smPolicySnssaiData => { '01' => { snssai => { sst => 1 }, smPolicyDnnData => {
        internet => { dnn => 'internet', gbrUl => '3 Mbps', gbrDl => '3 Mbps' } } } } }] if $r->{path} =~ m{/policy-data/ues/[^/]+/sm-data};
    return [404, { status => 404, cause => 'DATA_NOT_FOUND' }] unless $r->{path} =~ m{/ue-policy-set};
    return [500] unless defined $dnn;
    return [200, { urspRules => [{ precedence => 10, trafficDescriptor => { dnn => $dnn }, routeSelectionDescriptors => [
        { precedence => 10, sscMode => 1, snssai => { sst => 1 }, dnn => $dnn, pduSessionType => 'ipv4v6' }] }] }];
});

my %amf = (transfer => 202, subscribe => 201); # what it answers
my %uri; # the callbacks that the PCF gave it: complete, failure and connected
my @commands; # the MANAGE UE POLICY COMMANDs
role(amf => sub { my ($r) = @_;
    return [204] if $r->{method} eq 'DELETE';
    if ($r->{path} =~ m{/n1-n2-messages/subscriptions$}) { $uri{complete} = $r->{json}{n1NotifyCallbackUri}; return [201, { n1n2NotifySubscriptionId => 'n1' }] }
    if ($r->{path} =~ m{/n1-n2-messages$}) {
        push @commands, values %{ $r->{part} };
        $uri{failure} = $r->{json}{n1n2FailureTxfNotifURI} // $uri{failure};
        return [$amf{transfer}, { cause => $amf{transfer} == 202 ? 'ATTEMPTING_TO_REACH_UE' : 'UE_NOT_REACHABLE' }];
    }
    if ($r->{path} =~ m{^/namf-evts}) { $uri{connected} = $r->{json}{subscription}{eventNotifyUri}; return [$amf{subscribe}, { subscriptionId => 'evt' }] }
    return [204]; # a notification of the PCF
});
role($_ => sub { return [204] }) for 'smf', 'af';
sub notified { return scalar(() = seen('amf', qr{^/callback})) }

# --- the UE policy container (TS 24.501 Annex D) ----------------------------------------------------
sub digits { my $d = unpack 'h*', $_[0]; return substr($d, 0, 3) . '-' . substr($d, 4, 2) . (substr($d, 3, 1) =~ s/f//r) } # a PLMN
sub sections { # of a command: PLMN/UPSC:PARTS, where PARTS is `none` for a section to delete, or the DNNs in its rules
    my (undef, undef, $list) = unpack 'CCn/a', $_[0];
    my @out;
    while (length $list) {
        my ($sub) = unpack 'n/a', $list;
        substr $list, 0, 2 + length $sub, '';
        my $plmn = digits(substr $sub, 0, 3, '');
        while (length $sub) {
            my ($one) = unpack 'n/a', $sub;
            substr $sub, 0, 2 + length $one, '';
            my $upsc = unpack 'n', substr $one, 0, 2, '';
            my @names = $one =~ /(internet|ims)/;
            push @out, "$plmn/$upsc:" . (length $one ? $names[0] // 'other' : 'none');
        }
    }
    return join(',', @out) || 'none';
}
sub base64 { my $s = pack 'u', $_[0]; $s =~ s/^.//mg; $s =~ s/\n//g; $s =~ tr{` -_}{AA-Za-z0-9+/}; my $pad = (3 - length($_[0]) % 3) % 3; substr $s, -$pad, $pad, '=' x $pad if $pad; return $s }
sub holds { # a UE STATE INDICATION: the UE has these UPSCs of 001-01
    my $upsi = @_ ? pack('n/a', pack 'H*n*', '00f110', @_) : '';
    return base64(pack('CC', 0, 4) . pack('n/a', $upsi) . "\1\0");
}

# --- the AMF as the consumer ------------------------------------------------------------------------
my $POLICIES = '/npcf-ue-policy-control/v1/policies';
my $GUAMI = { plmnId => $VISITED, amfId => \'"020040"' };
sub registers { # UE MEMBERS...: its UE policy association
    my ($ue, %more) = @_;
    my $r = ask('POST', $POLICIES, { notificationUri => at('amf') . '/callback', supi => "imsi-00101000000$ue", suppFeat => \'"20000000"',
        servingPlmn => $VISITED, guami => $GUAMI, %more });
    stop("no association: $r->{status}") unless $r->{status} eq '201';
    return $r->{headers}{location};
}
sub updated { my $r = ask('POST', "$_[0]/update", $_[1]); return $r->{status} . '/' . join '+', @{ $r->{json}{triggers} || ['none'] } }
sub commands { my ($n, $secs) = @_; run($secs // 10, sub { @commands >= $n }); run(0.3); return scalar @commands }
sub accepts { # the UE carries out the last command
    my $pdu = pack 'CC', unpack('C', $commands[-1] // "\0"), 2;
    return ask('POST', $uri{complete} // '/none', { n1MessageContainer => { n1MessageClass => 'UPDP', n1MessageContent => { contentId => 'n1' } } }, n1 => $pdu)->{status};
}
sub connected { return ask('POST', $uri{connected} // '/none', { reportList => [{ type => 'CONNECTIVITY_STATE_REPORT',
    cmInfoList => [{ cmState => 'CONNECTED', accessType => '3GPP_ACCESS' }] }] })->{status} }

# --- the cases ------------------------------------------------------------------------------------
sub case_changed_rules {
    start();
    my @steps = (['first', 'internet'], ['changed', 'ims', 1], ['unchanged', 'ims', 1], ['removed', 'ims', 1, 2]);
    for (@steps) {
        my ($step, $has, @held) = @$_;
        ($dnn, my $before) = ($has, scalar @commands);
        my $at = registers('2840', uePolReq => holds(@held));
        my $new = commands($before + 1, 3) - $before;
        show($step => $new ? sections($commands[-1]) : 'nothing', commands => $new, complete => $new ? accepts() : 'none');
        ask('DELETE', $at);
        run(0.3);
    }
}

sub case_updates {
    start();
    my $at = registers('2857');
    commands(1);
    show(delivered => scalar @commands, complete => accepts());
    my $told = notified();
    my $answer = updated($at, { notificationUri => at('amf') . '/callback/2', guami => $GUAMI, servingNfId => '6b1d7e3c-0000-4000-8000-000000002857' });
    show(new_amf => $answer, commands => commands(2, 2) - 1);
    my $n = @commands;
    show(reported => updated($at, { triggers => ['UE_POLICY'] }), commands => commands($n + 1, 3) - $n, told => notified() - $told);
    ($n, $dnn) = (scalar @commands, 'ims');
    my $update = updated($at, { triggers => ['UE_POLICY'] });
    my $new = commands($n + 1, 3) - $n;
    show(changed => $new ? sections($commands[-1]) : 'nothing', update => $update, commands => $new, complete => $new ? accepts() : 'none');
    $told = notified();
    $n = @commands;
    show(ending => updated($at, { triggers => ['REQ_UE_POL_ASS_TERM'] }), told => do { run(1); notified() - $told }, commands => @commands - $n);
    my ($last) = (seen('amf', qr{^/callback}))[-1];
    show(terminate => $last ? $last->{path} : 'none', cause => $last ? $last->{json}{cause} : 'none');
    $told = notified();
    show(delete => ask('DELETE', $at)->{status}, told => do { run(1); notified() - $told });
}

sub case_no_answer {
    start();
    registers('2856');
    my $n = commands(6, 9);
    my %different = map { $_ => 1 } @commands;
    show(commands => $n, different => scalar keys %different);
}

sub case_ue_away {
    start();
    @amf{qw(transfer subscribe)} = (504, 403);
    registers('2860');
    show(tries => commands(2, 5) >= 2 ? 'again' : 'once');
    $amf{transfer} = 202;
    my $n = @commands;
    my $came = commands($n + 1, 10) > $n;
    show(back => $came ? 'delivered' : 'nothing', complete => $came ? accepts() : 'none');
}

sub case_udr_down {
    start();
    undef $dnn;
    registers('2861');
    show(down => commands(1, 2));
    $dnn = 'ims';
    show(up => commands(1, 10) ? sections($commands[0]) : 'nothing');
}

sub case_failed_page {
    start();
    registers('2862');
    commands(1);
    show(page => ask('POST', $uri{failure} // '/none', { cause => 'UE_NOT_RESPONDING', n1n2MsgDataUri => at('amf') . '/x' })->{status},
        more => commands(2, 3) - 1);
    my $n = @commands;
    show(connected => connected(), more => commands($n + 1, 3) - $n, complete => accepts());
    $n = @commands;
    show(later => connected(), more => commands($n + 1, 2) - $n);
}

sub case_policy_kept { # the PCF is killed once the UE has its policy
    unlink glob "$arg{dir}/state.json*";
    $state = "$arg{dir}/state.json";
    start();
    my $at = registers('2863');
    commands(1);
    my $complete = accepts();
    run(1);
    my ($stored) = grep { $_->{method} =~ /^P/ && $_->{method} ne 'POST' } seen('udr', qr{/ue-policy-set});
    show(complete => $complete, stored => $stored && $stored->{method},
        upsis => $stored && join('+', @{ $stored->{json}{upsis} || [] }));
    kill 'KILL', $pcf;
    waitpid $pcf, 0;
    my $before = () = seen('udr', qr{/subs-to-notify});
    start();
    run(10, sub { $before < (() = seen('udr', qr{/subs-to-notify})) });
    run(0.5);
    show(update => updated($at, { notificationUri => at('amf') . '/callback/2' }));
    my ($path) = ((seen('udr', qr{/subs-to-notify}))[-1]{json}{notificationUri} // '') =~ m{^http://[^/]+(/.*)};
    $dnn = 'ims';
    my $told = ask('POST', $path // '/none', { ueId => 'imsi-001010000002863' })->{status};
    show(change => $told, new => commands(2, 3) > 1 ? sections($commands[-1]) : 'nothing');
}
sub case_registers_again {
    start($GOLD);
    my $ue = 'imsi-001010000002841';
    my @at = map { ask('POST', '/npcf-am-policy-control/v1/policies', { notificationUri => at('amf') . "/callback/$_", supi => $ue,
        suppFeat => \'"0"', guami => $GUAMI, servingPlmn => $VISITED })->{headers}{location} // stop('no association') } 'old', 'new';
    show(delete_old => ask('DELETE', $at[0])->{status});
    run(0.5);
    my ($subscribed) = seen('udr', qr{/subs-to-notify});
    my ($path) = ($subscribed ? $subscribed->{json}{notificationUri} // '' : '') =~ m{^http://[^/]+(/.*)};
    $am = { subscCats => ['gold'] };
    my $told = ask('POST', $path // '/none', { ueId => $ue })->{status};
    run(1);
    show(change => $told, new => join('+', map { $_->{json}{rfsp} // 'none' } seen('amf', qr{^/callback/new})) || 'none',
        old => scalar(() = seen('amf', qr{^/callback/old})));
}

sub case_am_policy {
    start($GOLD);
    my $ue = 'imsi-001010000002864';
    my $r = ask('POST', '/npcf-am-policy-control/v1/policies', { notificationUri => at('amf') . '/callback/am', supi => $ue,
        suppFeat => \'"0"', guami => $GUAMI, servingPlmn => $VISITED, rfsp => 2 });
    my $policy = sub { my ($p) = @_; # RFSP, the areas of PRAs, and the triggers
        return (rfsp => $p->{rfsp} // 'none',
            pras => ref $p->{pras} ? join('+', sort keys %{ $p->{pras} }) : exists $p->{pras} ? 'null' : 'none',
            triggers => ref $p->{triggers} ? join('+', @{ $p->{triggers} }) : exists $p->{triggers} ? 'null' : 'none');
    };
    show(create => $r->{status}, $policy->($r->{json}));
    run(0.5);
    my ($subscribed) = seen('udr', qr{/subs-to-notify});
    my ($path) = ($subscribed ? $subscribed->{json}{notificationUri} // '' : '') =~ m{^http://[^/]+(/.*)};
    my $change = sub { my ($name, $data) = @_;
        my $n = () = seen('amf', qr{^/callback/am/update$});
        $am = $data;
        my $status = ask('POST', $path // '/none', { ueId => $ue })->{status};
        run(2, sub { my $now = () = seen('amf', qr{^/callback/am/update$}); $now > $n });
        my $told = (seen('amf', qr{^/callback/am/update$}))[$n];
        show($name => $status, $told ? $policy->($told->{json}) : (told => 'nothing'));
    };
    $change->(gold => { subscCats => ['gold'], praInfos => { 11 => { praId => \'"11"' } } });
    $change->(gone => {});
}

sub case_policy_array {
    start($GOLD);
    my @ue = map { "imsi-00101000000296$_" } 6, 7;
    for my $n (0, 1) {
        my $r = ask('POST', '/npcf-am-policy-control/v1/policies', { notificationUri => at('amf') . "/callback/am$n", supi => $ue[$n],
            suppFeat => \'"0"', guami => $GUAMI, servingPlmn => $VISITED, rfsp => 2 });
        stop("no AM policy association: $r->{status}") unless $r->{status} == 201;
    }
    run(0.5);
    my ($subscribed) = seen('udr', qr{/subs-to-notify});
    my ($path) = ($subscribed ? $subscribed->{json}{notificationUri} // '' : '') =~ m{^http://[^/]+(/.*)};
    my $change = sub { my ($name, $data, $wanted, $body) = @_;
        my $all = sub { join '+', map { my $n = $_; my @u = seen('amf', qr{^/callback/am$n/update$}); scalar @u } 0, 1 };
        $am = $data;
        my $status = ask('POST', $path // '/none', $body)->{status};
        run(2, sub { $all->() eq $wanted });
        run(0.5);
        show($name => $status, updates => $all->());
    };
    my $gold = { subscCats => ['gold'] };
    $change->(both => $gold, '1+1', [map { { ueId => $_, amPolicyData => $gold } } @ue]);
    $change->(deleted => {}, '2+1', [{ delResources => ["/nudr-dr/v2/policy-data/ues/$ue[0]/am-data"] }]);
    $change->(earlier => {}, '2+2', { ueId => $ue[1] });
}

my $HOME = { mcc => \'"001"', mnc => \'"01"' };
sub sm_policy { # MEMBERS...: of a PDU session, with the address 10.45.0.9 if they name none; and the answer
    my %more = @_ ? @_ : (ipv4Address => \'"10.45.0.9"');
    my $r = ask('POST', '/npcf-smpolicycontrol/v1/sm-policies', { supi => 'imsi-001010000002848', pduSessionId => 5, dnn => 'internet',
        pduSessionType => 'IPV4', sliceInfo => { sst => 1 }, notificationUri => at('smf') . '/callback',
        servingNetwork => $HOME, suppFeat => \'"0"', %more });
    my $at = $r->{headers}{location} // stop("no association: $r->{status}");
    return wantarray ? ($at, $r->{json}) : $at;
}

sub case_usage_limit {
    start();
    my $all = { limitId => 'month', usageLimit => { totalVolume => 800_000_000 } };
    my $left; # the UsageMonData
    my $others = $role{udr}{answer};
    role(udr => sub { my ($r) = @_;
        return $others->($r) unless $r->{path} =~ m{/sm-data(/month)?};
        if ($r->{method} eq 'PUT') { $left = $r->{json}; return [204] }
        return $left ? [200, $left] : [404] if $1;
        return [200, { smPolicySnssaiData => { '01' => { snssai => { sst => 1 }, smPolicyDnnData => { internet => { dnn => 'internet' } } } },
            umDataLimits => { month => $all }, $left ? (umData => { month => $left }) : () }];
    });
    my $octets = sub { my ($decision) = @_; return $decision->{umDecs}{month}{volumeThreshold} };
    my $session = sub { my ($n) = @_;
        return sm_policy(pduSessionId => $n, notificationUri => at('smf') . "/callback/$n", suppFeat => \'"10"', ipv4Address => "10.45.0.$n");
    };
    my ($one, $first) = $session->(1);
    my ($two, $second) = $session->(2);
    show(first => $octets->($first), second => $octets->($second));
    my $report = sub { return { refUmIds => 'month', volUsage => $_[0] } };
    my $r = ask('POST', "$one/update", { repPolicyCtrlReqTriggers => ['US_RE'], accuUsageReports => [$report->(400_000_000)] });
    my $saved = sub { my ($n) = @_; run(5, sub { $left && $left->{allowedUsage}{totalVolume} == $n }); return $left ? $left->{allowedUsage}{totalVolume} : undef };
    show(report => $r->{status}, next => $octets->($r->{json}), saved => $saved->(400_000_000));
    $r = ask('POST', "$one/delete", { accuUsageReports => [$report->(400_000_000)] });
    my $gate = sub {
        my ($told) = reverse seen('smf', qr{^/callback/2/update$});
        my $gates = $told ? $told->{json}{smPolicyDecision}{traffContDecs} : {};
        return (map { $gates->{$_}{flowStatus} } grep { /used-up/ } keys %$gates)[0];
    };
    run(5, sub { $gate->() });
    show(delete => $r->{status}, saved => $saved->(0), other => $gate->());
}

sub case_af_events {
    start();
    my $at = sm_policy();
    my $flow = sub { return ["permit out 17 from 192.0.2.$_[0] to assigned"] };
    my $r = ask('POST', '/npcf-policyauthorization/v1/app-sessions', { ascReqData => { notifUri => at('af') . '/af', suppFeat => \'"0"',
        ueIpv4 => \'"10.45.0.9"', evSubsc => { events => [map { { event => $_ } } 'QOS_NOTIF', 'PLMN_CHG', 'ACCESS_TYPE_CHANGE'] },
        medComponents => { 1 => { medCompN => 1, medType => 'AUDIO', fStatus => 'DISABLED', marBwUl => '128 Kbps', marBwDl => '128 Kbps',
            medSubComps => { 1 => { fNum => 1, fDescs => $flow->(1) }, 2 => { fNum => 2, fDescs => $flow->(2), flowUsage => 'RTCP' } } } } } });
    my $met = $r->{json}{evsNotif};
    show(subscribe => $r->{status}, plmn => $met ? "$met->{plmnId}{mcc}-$met->{plmnId}{mnc}" : 'none');
    run(5, sub { seen('smf', qr{/update$}) });
    my ($notify) = seen('smf', qr{/update$});
    my $decision = $notify ? $notify->{json}{smPolicyDecision} : {};
    my %gate = map { my $id = $_;
        my $rule = $decision->{pccRules}{$id};
        map { my ($n) = $_->{flowDescription} =~ /192\.0\.2\.(\d)/;
            my $tc = $decision->{traffContDecs}{ $rule->{refTcData}[0] // '' };
            my $qos = $decision->{qosDecs}{ $rule->{refQosData}[0] };
            ($n => { id => $id, status => $tc ? $tc->{flowStatus} : 'none', qnc => $qos->{qnc} ? 1 : 0 }) } @{ $rule->{flowInfos} };
    } keys %{ $decision->{pccRules} || {} };
    show(media => $gate{1}{status}, rtcp => $gate{2}{status}, qnc => $gate{1}{qnc});
    my $event = sub { my ($member, $update) = @_;
        my $n = () = seen('af', qr/./);
        my $status = ask('POST', "$at/update", $update)->{status};
        run(2, sub { my $now = () = seen('af', qr/./); $now > $n });
        my $told = (seen('af', qr/./))[$n];
        my $value = $told ? $told->{json}{$member} : undef;
        return ($status, $told ? "$told->{json}{evNotifs}[0]{event}/" . (ref $value ? $value->[0]{notifType} : $value) : 'none');
    };
    my ($status, $told) = $event->('qncReports', { repPolicyCtrlReqTriggers => ['QOS_NOTIF'],
        qncReports => [{ refPccRuleIds => [$gate{1}{id}], notifType => 'NOT_GUARANTEED' }] });
    show(lost => $status, event => $told);
    ($status, $told) = $event->('accessType', { repPolicyCtrlReqTriggers => ['AC_TY_CH'], accessType => 'NON_3GPP_ACCESS' });
    show(wifi => $status, event => $told);
    my $subscription = (seen('af', qr/./))[-1];
    show(names => $subscription ? $subscription->{json}{evSubsUri} =~ m{^http://[^/]+/npcf-policyauthorization/} ? 'uri' : 'path' : 'none');
}

sub case_signalling_path {
    start("  ims: true\n");
    my $at = sm_policy();
    my $sessions = '/npcf-policyauthorization/v1/app-sessions';
    my $session = sub { my ($name, %more) = @_;
        return ask('POST', $sessions, { ascReqData => { notifUri => at('af') . "/$name", suppFeat => \'"50"', ueIpv4 => \'"10.45.0.9"', %more } });
    };
    my $component = sub { return { 0 => { medCompN => 0, medSubComps => { $_[0]{fNum} => { flowUsage => 'AF_SIGNALLING', %{ $_[0] } } } } } };
    my %path = (evSubsc => { events => [{ event => 'FAILED_RESOURCES_ALLOCATION' }] }, medComponents => $component->({ fNum => 0 }));
    my $updates = sub { return map { $_->{json}{smPolicyDecision} } seen('smf', qr{/update$}) };
    my $rule = sub { my ($decision) = reverse $updates->(); # the one rule of the last update
        my ($id) = keys %{ $decision->{pccRules} || {} } or return {};
        my $rule = $decision->{pccRules}{$id};
        return { id => $id, qi => $decision->{qosDecs}{ $rule->{refQosData}[0] }{'5qi'}, flows => scalar @{ $rule->{flowInfos} || [] } };
    };
    my $more = sub { my ($n, $secs) = @_; run($secs, sub { $updates->() > $n }); return $updates->() - $n };
    my $one = $session->('one', %path);
    my $two = $session->('two', %path);
    show(subscribe => "$one->{status}+$two->{status}", features => $one->{json}{ascRespData}{suppFeat}, updates => $more->(0, 2));
    my $n = $updates->();
    my $r = ask('PATCH', $one->{headers}{location}, { ascReqData => { medComponents => $component->({ fNum => 1, fStatus => 'ENABLED', afSigProtocol => 'SIP',
        fDescs => ['permit out 17 from 192.0.2.60 5060 to 10.45.0.9 5060', 'permit in 17 from 10.45.0.9 5060 to 192.0.2.60 5060'] }) } });
    $more->($n, 5);
    my $sip = $rule->();
    show(sip => $r->{status}, '5qi' => $sip->{qi}, flows => $sip->{flows});
    $r = ask('POST', "$at/update", { repPolicyCtrlReqTriggers => ['RES_RELEASE'],
        ruleReports => [{ pccRuleIds => [$sip->{id}], ruleStatus => 'INACTIVE', failureCode => 'RESOURCE_RELEASED' }] });
    run(5, sub { seen('af', qr{/one/notify}) && seen('af', qr{/two/notify}) });
    show(lost => $r->{status}, map { my ($name) = $_;
        my ($told) = seen('af', qr{/$name/notify});
        my $event = $told ? $told->{json}{evNotifs}[0] : {};
        ($name => $told ? "$event->{event}/" . ($event->{flows}[0]{medCompN} // 'none') : 'none') } 'one', 'two');
    $n = $updates->();
    my %audio = (medComponents => { 1 => { medCompN => 1, medType => 'AUDIO', marBwUl => '64 Kbps', marBwDl => '64 Kbps',
        medSubComps => { 1 => { fNum => 1, fDescs => ['permit out 17 from 192.0.2.61 to assigned'] } } } });
    my $call = $session->('call', %audio, servInfStatus => 'PRELIMINARY');
    show(offer => $call->{status}, updates => $more->($n, 2));
    $n = $updates->();
    $r = ask('PATCH', $call->{headers}{location}, { ascReqData => { %audio, servInfStatus => 'FINAL' } });
    show(answer => $r->{status}, updates => $more->($n, 5));
}

sub case_pc_events {
    start();
    my $at = sm_policy();
    my $access = sub { ask('POST', "$at/update", { repPolicyCtrlReqTriggers => ['AC_TY_CH'], accessType => $_[0] }) };
    $access->('3GPP_ACCESS');
    my $subscribe = sub { my ($id, $info, %more) = @_;
        return ask('POST', '/npcf-eventexposure/v1/subscriptions', { notifUri => at('af') . '/af', notifId => $id, eventSubs => ['AC_TY_CH'],
            eventsRepInfo => $info, %more });
    };
    my $answer = sub { my $r = $subscribe->(@_); return $r->{status} . ($r->{json}{cause} ? "/$r->{json}{cause}" : '') };
    my $time = sub { return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(now + $_[0])) };
    show(past => $answer->('past', { monDur => $time->(-60) }), group => $answer->('group', {}, groupId => \'"00000001-001-01-01"'));
    my $first = $subscribe->('first', { immRep => \'true' }, suppFeat => \'"1ff"')->{json};
    show(features => $first->{suppFeat}, first => ($first->{eventNotifs} || [{}])->[0]{accType});
    my $once = $subscribe->('once', { notifMethod => 'ONE_TIME' })->{headers}{location};
    my $soon = $subscribe->('soon', { monDur => $time->(6) }, filterSnssais => [{ sst => 2 }])->{headers}{location};
    my $there = sub { return defined $_[0] ? ask('GET', $_[0])->{status} : 'none' };
    show(before => $there->($soon));
    $access->($_) for 'NON_3GPP_ACCESS', '3GPP_ACCESS';
    run(2);
    my %told; $told{ $_->{json}{notifId} // '' }++ for seen('af', qr/./);
    show(first => $told{first} // 0, once => $told{once} // 0, other_slice => $told{soon} // 0);
    show(once => $there->($once));
    run(6);
    show(after => $there->($soon));
    role(silent => sub { return });
    $subscribe->("silent-$_", {}, notifUri => at('silent') . '/x') for 1, 2;
    my $since = now;
    my $status = $access->('NON_3GPP_ACCESS')->{status};
    show(silent_consumers => $status, waits => now() - $since < 2 ? 0 : 1);
}

sub case_bsf_binding {
    my ($n, %held) = (0);
    role(bsf => sub { my ($r) = @_;
        my ($id) = $r->{path} =~ m{/pcfBindings/([^/?]+)$};
        if ($r->{method} eq 'POST') { $held{ ++$n } = 1; return [201, $r->{json}, 'location', at('bsf') . "/nbsf-management/v1/pcfBindings/$n"] }
        return [204] unless defined $id; # nobody is found
        return [404, { status => 404, cause => 'BINDING_NOT_FOUND' }] unless $held{$id};
        delete $held{$id} if $r->{method} eq 'DELETE';
        return [204];
    });
    my $made = sub { my ($secs, $since, $name) = @_; # the UE address in a new binding
        my @new;
        run($secs, sub { @new = grep { $_->{method} eq 'POST' && defined $_->{json}{$name} } seen('bsf', qr/./, $since) });
        return @new ? $new[-1]{json}{$name} : undef;
    };
    start();
    my $at = sm_policy();
    show(no_bsf => $made->(2, 0, 'ipv4Addr'));
    $SERVICE{BSF} = ['nbsf-management'];
    show(bsf_is_there => $made->(70, 0, 'ipv4Addr'));
    my $since = now;
    %held = ();
    show(bsf_restarted => $made->(70, $since, 'ipv4Addr'));
    my %other = (supi => 'imsi-001010000002869');
    sm_policy(%other, pduSessionType => 'IPV6', ipv6AddressPrefix => '2001:db8:2869::/64');
    show(ipv6 => $made->(5, 0, 'ipv6Prefix'));
    ($at, my $decision) = sm_policy(%other, pduSessionId => 6, pduSessionType => 'ETHERNET');
    my $asked = grep { $_ eq 'UE_MAC_CH' } @{ $decision->{policyCtrlReqTriggers} };
    ask('POST', "$at/update", { repPolicyCtrlReqTriggers => ['UE_MAC_CH'], ueMac => '0a-00-00-28-69-01' });
    show(ethernet => $made->(5, 0, 'macAddr48'), asked => $asked);
}

sub case_moved_address {
    my (%held, $n);
    role(bsf => sub { my ($r) = @_;
        my ($id) = $r->{path} =~ m{/pcfBindings/([^/?]+)$};
        if ($r->{method} eq 'POST') { $held{ $id = ++$n } = $r->{json}; return [201, $r->{json}, 'location', at('bsf') . "/nbsf-management/v1/pcfBindings/$id"] }
        return [204] unless defined $id; # nobody is found
        return [404, { status => 404, cause => 'BINDING_NOT_FOUND' }] unless $held{$id};
        if ($r->{method} eq 'DELETE') { delete $held{$id}; return [204] }
        my %all = (%{ $held{$id} }, %{ $r->{json} || {} }); # a PATCH: null takes a member away
        $held{$id} = { map { defined $all{$_} ? ($_ => $all{$_}) : () } keys %all };
        return [200, $held{$id}];
    });
    $SERVICE{BSF} = ['nbsf-management'];
    start();
    my $address = '10.45.0.9';
    for my $end ('update', 'delete') {
        my $first = $end eq 'update' ? 1 : 3;
        my ($old, $new) = map { scalar sm_policy(supi => "imsi-00101000000285$_", pduSessionId => $_, notificationUri => at('smf') . "/callback/$_",
            ipv4Address => $_ == $first ? \"\"$address\"" : \"\"10.45.1.$_\"") } $first, $first + 1;
        my $got = ask('POST', "$new/update", { repPolicyCtrlReqTriggers => ['UE_IP_CH'], ipv4Address => \"\"$address\"", relIpv4Address => \"\"10.45.1.@{[$first + 1]}\"" });
        my $left = $end eq 'delete' ? ask('POST', "$old/delete", {})
            : ask('POST', "$old/update", { repPolicyCtrlReqTriggers => ['UE_IP_CH'], relIpv4Address => \"\"$address\"" });
        my $since = now;
        my $af = ask('POST', '/npcf-policyauthorization/v1/app-sessions', { ascReqData => { notifUri => at('af') . '/af', suppFeat => \'"0"',
            ueIpv4 => \"\"$address\"", medComponents => { 1 => { medCompN => 1, medType => 'AUDIO', marBwUl => '128 Kbps', marBwDl => '128 Kbps',
                medSubComps => { 1 => { fNum => 1, fDescs => ['permit out 17 from 192.0.2.1 to assigned'] } } } } } });
        run(5, sub { seen('smf', qr{^/callback/\d+/update$}, $since) });
        my ($told) = map { $_->{path} =~ /(\d+)/ } seen('smf', qr{^/callback/\d+/update$}, $since);
        my $named = sub { return grep { ($_->{ipv4Addr} // '') eq $address } values %held };
        run(10, sub { $named->() == 1 });
        show(first => $end, took => $got->{status}, gave => $left->{status}, af => $af->{status},
            on => !defined $told ? 'none' : $told == $first + 1 ? 'second' : 'first', bindings => scalar $named->());
        ask('POST', "$_/delete", {}) for $end eq 'delete' ? $new : ($old, $new);
    }
}

sub signing_key { # a new P-256 key in a file, for the assertions that a request to an SCP needs
    open my $random, '<', '/dev/urandom' or stop("/dev/urandom: $!");
    read($random, my $secret, 32) == 32 or stop('no random numbers');
    my $pem = base64(pack('H*', '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420') . $secret);
    my $name = 'PRIVATE KEY';
    mkdir $arg{dir};
    open my $f, '>', "$arg{dir}/cca.key" or stop("$arg{dir}: $!");
    print $f "-----BEGIN $name-----\n", $pem =~ s/(.{64})/$1\n/gr, "\n-----END $name-----\n";
    return "$arg{dir}/cca.key";
}

sub case_udr_data_set {
    my $spare = 1; # the UDR `spare`, first by its priority, has no policy data
    my $there = 1; # the one with it
    role(spare => sub { return [404, { status => 404, cause => 'DATA_NOT_FOUND' }] });
    my $others = $role{nrf}{answer};
    my $found = sub { return [200, { validityPeriod => 5, nfInstances => [map { my ($name, $priority, @sets) = @$_; {
        nfInstanceId => "35990000-0000-4000-8000-00000000000$priority", nfType => 'UDR', nfStatus => 'REGISTERED', priority => $priority,
        ipv4Addresses => ['127.0.0.1'], (@sets ? (udrInfo => { supportedDataSets => \@sets }) : ()), nfServices => [{ serviceInstanceId => 'dr',
            serviceName => 'nudr-dr', scheme => 'http', nfServiceStatus => 'REGISTERED', ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{$name}{port} }] }] } }
        ($spare ? ['spare', 1, 'SUBSCRIPTION'] : ()), ($there ? ['udr', 2] : ())] }] };
    role(nrf => sub { my ($r) = @_; return $r->{path} =~ /target-nf-type=UDR/ ? $found->() : $others->($r) });
    # An SCP that takes the data set at its word: it goes to the UDR that has it.
    role(scp => sub { my ($r) = @_;
        return [204] if ($r->{headers}{'3gpp-sbi-discovery-target-nf-type'} // '') ne 'UDR';
        return ($r->{headers}{'3gpp-sbi-discovery-data-set'} // '') =~ /P_UE|POLICY/ ? $role{udr}{answer}->($r) : [404, { status => 404, cause => 'DATA_NOT_FOUND' }];
    });
    my $policy = sub { # whether the decision has the bit rate of the UDR, and what the spare UDR got
        my $since = now;
        my (undef, $decision) = sm_policy();
        my ($data) = seen('udr', qr{/sm-data}, $since);
        ($data) = grep { ($_->{headers}{'3gpp-sbi-discovery-data-set'} // '') ne '' } seen('scp', qr{/sm-data}, $since) unless $data;
        return ($data ? 'udr' : 'default', scalar(() = seen('spare', qr{/policy-data/}, $since)), $decision->{sessRules} ? 'yes' : 'no');
    };
    # The search for the subscription to policy data has a warning of its own, every 30 s (policy_data_sub.rs).
    my $told = sub { open my $f, '<', "$arg{dir}/pcf.log" or return 0; seek $f, $log_from, 0; return scalar grep { / WARN / && /Until the NRF lists a UDR/ } <$f> };
    for my $by ('pcf', 'scp') {
        start('', $by eq 'scp' ? (NEXTGCORE_SBI_SCP => at('scp'), NEXTGCORE_SBI_SCP_DISCOVERY => 'scp',
            NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE => signing_key()) : ());
        my ($data, $asked, $decided) = $policy->();
        show(search => $by, data => $data, spare => $asked, decided => $decided, warned => $told->());
        last if $by eq 'scp';
        $there = 0;
        run(8);
        ($data, $asked, $decided) = $policy->();
        $policy->();
        show(search => $by, udr => 'gone', data => $data, spare => $asked, decided => $decided, warned => $told->());
        $there = 1;
        kill TERM => $pcf;
        waitpid $pcf, 0;
    }
}

sub case_lost_subscription {
    my ($number, $held, $online) = (0, 0, \'false'); # the subscription the UDR has, and the charging of the sessions
    my $others = $role{udr}{answer};
    role(udr => sub { my ($r) = @_;
        if ($r->{method} eq 'POST') { $held = ++$number; return [201, $r->{json}, 'location', at('udr') . "/nudr-dr/v2/policy-data/subs-to-notify/$number"] }
        if ($r->{path} =~ m{/subs-to-notify/(\d+)}) { return $1 == $held ? [200, {}] : [404, { status => 404, cause => 'SUBSCRIPTION_NOT_FOUND' }] }
        return $others->($r) unless $r->{path} =~ m{/policy-data/ues/[^/]+/sm-data};
        return [200, { smPolicySnssaiData => { '01' => { snssai => { sst => 1 }, smPolicyDnnData => { internet => { dnn => 'internet', online => $online } } } } }];
    });
    start($GOLD, PCF_POLICY_DATA_AUDIT_SECS => 1);
    run(10, sub { $number }) or stop('the PCF has not subscribed');
    my $ue = 'imsi-001010000004002';
    my $r = ask('POST', '/npcf-am-policy-control/v1/policies', { notificationUri => at('amf') . '/callback/am', supi => $ue,
        suppFeat => \'"0"', guami => $GUAMI, servingPlmn => $VISITED, rfsp => 2 });
    sm_policy(supi => $ue);
    run(3); # past the reading after the first subscription
    show(am => $r->{status}, subscriptions => $number);
    for my $data ('same', 'changed') {
        my $since = now;
        ($am, $online) = ({ subscCats => ['gold'] }, \'true') if $data eq 'changed';
        $held = 0; # and nobody is notified
        my $before = $number;
        run(10, sub { $number > $before });
        run(5); # some more looks
        my @am = seen('amf', qr{^/callback/am/update$}, $since);
        my @sm = seen('smf', qr{^/callback/update$}, $since);
        my ($charging) = map { values %{ $_->{json}{smPolicyDecision}{chgDecs} || {} } } @sm;
        show(data => $data, again => $number - $before, read => scalar(() = seen('udr', qr{/policy-data/ues/$ue/}, $since)) ? 'yes' : 'no',
            amf => scalar @am, rfsp => @am ? $am[0]{json}{rfsp} : 'none', smf => scalar @sm, online => $charging ? $charging->{online} : 'none');
    }
}

sub case_ue_qos {
    start("  policy:\n    ue_requested_5qis: [1]\n    home_plmns: [{ mcc: \"001\", mnc: \"01\" }]\n");
    my $at = sm_policy();
    my $asks = sub { my ($op, $five_qi, $rate, %more) = @_;
        my $r = ask('POST', "$at/update", { repPolicyCtrlReqTriggers => ['RES_MO_RE'], ueInitResReq => { ruleOp => $op, precedence => 90,
            packFiltInfo => [{ packFiltCont => 'permit out 17 from 192.0.2.1 5004 to assigned', flowDirection => 'UPLINK' }],
            reqQos => { '5qi' => $five_qi, gbrUl => $rate, gbrDl => $rate }, %more } });
        my $rules = $r->{json}{pccRules} || {};
        my ($id) = keys %$rules;
        my ($qos) = values %{ $r->{json}{qosDecs} || {} };
        return ($r->{status} . ($r->{json}{cause} ? "/$r->{json}{cause}" : ''), $id, $rules->{ $id // '' }, $qos);
    };
    my ($status, $id, $rule, $qos) = $asks->('CREATE_PCC_RULE', 1, '1 Mbps');
    show(create => $status, qos => $qos ? "$qos->{'5qi'}/" . ($qos->{gbrUl} // 'none') =~ s/ //r : 'none', filters => scalar @{ $rule->{flowInfos} || [] });
    ($status, my $second) = $asks->('CREATE_PCC_RULE', 1, '1 Mbps');
    show(second => $status, another => ($second // '') ne ($id // '') ? 1 : 0);
    show(rate => ($asks->('CREATE_PCC_RULE', 1, '2 Mbps'))[0], other_5qi => ($asks->('CREATE_PCC_RULE', 5, '1 Mbps'))[0]);
    ($status, my $gone, $rule) = $asks->('DELETE_PCC_RULE', 1, '1 Mbps', pccRuleId => $id);
    show(delete => $status, gone => ($gone // '') eq ($id // '') && !defined $rule ? 1 : 0);
}

sub case_locations {
    start();
    my $supi = 'imsi-001010000002848';
    my $association = { notificationUri => at('amf') . '/callback', supi => $supi, suppFeat => \'"0"', servingPlmn => $HOME, guami => $GUAMI };
    my @made = (am => ask('POST', '/npcf-am-policy-control/v1/policies', $association), ue => ask('POST', $POLICIES, $association));
    push @made, sm => { headers => { location => scalar sm_policy() } };
    my $app = ask('POST', '/npcf-policyauthorization/v1/app-sessions', { ascReqData => { notifUri => at('af') . '/af', suppFeat => \'"0"',
        ueIpv4 => \'"10.45.0.9"', medComponents => { 1 => { medCompN => 1, medType => 'AUDIO', medSubComps => {
            1 => { fNum => 1, fDescs => ['permit out 17 from 192.0.2.61 to assigned'] } } } } } });
    my $session = $app->{headers}{location} // '/none';
    push @made, app => $app, events => ask('PUT', "$session/events-subscription", { events => [{ event => 'ACCESS_TYPE_CHANGE' }], notifUri => at('af') . '/af' });
    push @made, exposure => ask('POST', '/npcf-eventexposure/v1/subscriptions', { notifUri => at('af') . '/af', notifId => 'n', eventSubs => ['AC_TY_CH'] });
    my $form = sub { my $at = $_[0]{headers}{location} // return 'none'; return $at =~ m{^http://127\.0\.0\.1:$SBI/npcf-} ? 'uri' : $at =~ m{^/} ? 'path' : 'other' };
    while (my ($name, $r) = splice @made, 0, 2) { show($name => $form->($r)) }
    show(delete => ask('POST', "$session/delete", {})->{status});
}

sub case_consumers {
    start();
    my ($profile) = grep { $_->{method} eq 'PUT' } seen('nrf', qr{/nf-instances/});
    my ($service) = grep { $_->{serviceName} eq 'npcf-policyauthorization' } map { ref $_ eq 'HASH' ? $_ : () } @{ $profile->{json}{nfServices} };
    show(policy_authorization => join '+', @{ $service->{allowedNfTypes} });
}

sub case_self_test {
    my %c;
    my $first = headers(\%c, pack 'H*', '828684418cf1e3c2e5f23a6ba0ab90f4ff'); # RFC 7541 C.4.1, C.4.2
    my $second = headers(\%c, pack 'H*', '828684be5886a8eb10649cbf');
    show(huffman => $first->{':authority'}, table => "$second->{':authority'},$second->{'cache-control'}");
    my $j = json('{"a": [1, {"b": "x\\u002dy\\"z"}], "c": true, "d": null}');
    show(json => "$j->{a}[1]{b},$j->{c}," . (defined $j->{d} ? 'set' : 'null'), text => text({ b => [1, 'x'], a => \'true', c => \'"0010"' }));
    role(self => sub { my ($r) = @_; [201, { got => $r->{json}{much}, n2 => unpack 'H*', $r->{part}{n2} }, 'location', 'x' x 200] });
    $SBI = $role{self}{port};
    my $a = answer(call('POST', '/self', { much => 'y' x 40000 }, n2 => "\0\xf1\x10"), 5);
    show(status => $a->{status}, body => length $a->{json}{got}, n2 => $a->{json}{n2}, header => length $a->{headers}{location}, path => (seen('self', qr/./))[0]{path});
    # The state indication as TS 24.501 D.5.4 has it, and a command with a section of rules and one to delete.
    show(base64 => join(',', map { base64($_) } 'a', 'ab', 'abc', "\0\xff\xfe"), holds => holds(1, 2));
    show(sections => sections(pack 'H*', '80010019' . '0017' . '00f110' . '000e' . '0001' . '000a01' . unpack('H*', "\x08internet") . '0002' . '0002'));
}

my $run = main->can("case_" . $case =~ tr/-/_/r) or die "no case $case\n";
$run->();
