#!/usr/bin/perl
# Everything around one MB-SMF, for verify-mbsmf: the NRF, the AMF, an AF, an SMF and an MB-UPF, on
# the loopback of one pod. It starts the MB-SMF of the image itself, for each case. Core Perl only
# (perl-base), so it runs in the stock MB-SMF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   mbsmf=PATH         the MB-SMF (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration and log (/tmp/verify-mbsmf)
#   upf=, upf_metrics=ADDRESS:PORT  the UPF of the case n4mb (127.0.0.7:8805, 127.0.0.1:9091)
#   sbi=, metrics=PORT              of the MB-SMF (7812, 9090)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the MB-SMF does not start or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (mbsmf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-mbsmf', upf => '127.0.0.7:8805',
    upf_metrics => '127.0.0.1:9091', sbi => 7812, metrics => 9090,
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

my $mbsmf; # its process ID
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; if ($mbsmf) { kill KILL => $mbsmf; waitpid $mbsmf, 0 } $? = $rc }

# --- JSON (RFC 8259), what the MB-SMF sends ----------------------------------------------------------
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

my (%listener, %connection, %datagram); # by file number
my %role; # NAME => { port, answer => sub (REQUEST) -> [STATUS, BODY, HEADERS...] or undef, no answer }
my @seen; # the requests of the MB-SMF: { role, at, method, path, json, part }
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
    return unless $connection{ fileno $c->{socket} // -1 }; # the MB-SMF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the MB-SMF, or the answer to one of ours
    my ($c, $stream) = @_;
    my $s = delete $c->{stream}{$stream};
    my ($json, $part) = parts($s->{headers}, $s->{body});
    if ($c->{call}) {
        @{ $c->{call} }{qw(status json part headers done)} = ($s->{headers}{':status'}, $json, $part, $s->{headers}, now);
        return hang_up($c);
    }
    my $r = { role => $c->{role}{name}, at => now, method => $s->{headers}{':method'},
        path => $s->{headers}{':path'}, json => $json, part => $part, c => $c, stream => $stream };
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
    my $type = $method eq 'PATCH' ? 'application/json-patch+json' : 'application/json';
    $body = defined $body ? text($body) : '';
    if (%part) {
        $type = 'multipart/related; boundary=verify';
        $body = join "\r\n", '--verify', 'Content-Type: application/json', '', $body,
            (map { ('--verify', 'Content-Type: application/vnd.3gpp.ngap', "Content-Id: $_", '', $part{$_}) } sort keys %part),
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

sub metric { my ($series, $at) = @_; # its value, or none
    my $s = IO::Socket::INET->new(PeerAddr => $at // "127.0.0.1:$METRICS", Timeout => 3) or return 'none';
    print $s "GET /metrics HTTP/1.0\r\nHost: nf\r\n\r\n";
    local $/;
    my $text = <$s> // '';
    return $text =~ /^\Q$series\E (\S+)$/m ? $1 : 'none';
}

# --- the loop -------------------------------------------------------------------------------------
sub run { # SECS UNTIL: wait SECS, or until UNTIL is true
    my ($secs, $until) = @_;
    my $end = now + $secs;
    while (1) {
        return 1 if $until && $until->();
        my $left = $end - now;
        return 0 if $left <= 0;
        my $bits = '';
        vec($bits, $_, 1) = 1 for keys %listener, keys %connection, keys %datagram;
        next unless select($bits, undef, undef, $left < 0.1 ? $left : 0.1) > 0;
        for my $fd (keys %connection) { on_tcp($connection{$fd}) if $connection{$fd} && vec $bits, $fd, 1 }
        for my $fd (keys %datagram) { on_pfcp($datagram{$fd}) if vec $bits, $fd, 1 }
        for my $fd (keys %listener) {
            next unless vec $bits, $fd, 1;
            my $s = $listener{$fd}{socket}->accept or next;
            $connection{ fileno $s } = { socket => $s, in => '', role => $listener{$fd} };
        }
    }
}

# --- the MB-SMF -----------------------------------------------------------------------------------
sub start { # ENVIRONMENT, more arguments in ARGS, `mbsmf.served` in SERVED
    my (%env) = @_;
    my $more = delete $env{ARGS} || [];
    my $served = delete $env{SERVED};
    stop("something listens on port $SBI") if listening();
    mkdir $arg{dir};
    open my $f, '>', "$arg{dir}/mbsmf.yaml" or stop("$arg{dir}: $!");
    print $f "mbsmf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: $SBI\n", $served ? "  served: $served\n" : '';
    close $f;
    unlink "$arg{dir}/mbsmf.log";
    $mbsmf = fork // stop("fork: $!");
    if (!$mbsmf) {
        delete $ENV{$_} for grep { /^(MBSMF|MB_|UPF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        %ENV = (%ENV, NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
            MBSMF_METRICS_PORT => $METRICS, NEXTGCORE_METRICS_BIND => '127.0.0.1', %env);
        open STDOUT, '>>', "$arg{dir}/mbsmf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{mbsmf} } $arg{mbsmf}, '-c', "$arg{dir}/mbsmf.yaml", '--nrf-uri', at('nrf'), @$more or POSIX::_exit(127);
    }
    run(30, sub { waitpid($mbsmf, POSIX::WNOHANG()) == 0 or stop('the MB-SMF ended'); seen('nrf', qr{/nf-instances/}) && listening() })
        || stop('the MB-SMF did not start');
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }
sub logged { my ($what) = @_; # how many lines of its log have this
    open my $f, '<', "$arg{dir}/mbsmf.log" or return 0;
    return scalar grep { /$what/ } <$f>;
}

# --- the NFs around it ----------------------------------------------------------------------------
my $PLMN = { mcc => \'"001"', mnc => \'"01"' };
sub tmgi { return { mbsServiceId => \"\"$_[0]\"", plmnId => $PLMN } }
sub tac { return { taiList => [{ plmnId => $PLMN, tac => \"\"$_[0]\"" }] } }
sub node { return { plmnId => $PLMN, gNbId => { bitLength => 24, gNBValue => \"\"$_[0]\"" } } }
sub names { return join(',', map { $_->{gNbId}{gNBValue} } @{ $_[0] || [] }) || 'none' } # of nodes
sub flow { my ($n, $qi, %more) = @_; return ($n => { mbsMedCompNum => $n, mbsQoSReq => { '5qi' => $qi, %more } }) }

my @update_statuses; # what the AMF says to the next ContextUpdates, then 204
my $profile = {}; # of the MB-SMF at the NRF
role(nrf => sub { my ($r) = @_;
    if ($r->{method} eq 'PUT') { $profile = $r->{json}; return [201, $profile] }
    if ($r->{method} eq 'PATCH') { $_->{path} =~ m{^/(\w+)$} and $profile->{$1} = $_->{value} for @{ $r->{json} } }
    return [204] if $r->{method} ne 'GET';
    return [200, { validityPeriod => 60, nfInstances => [{ nfInstanceId => '6b1d7e3c-0000-4000-8000-000000003119', nfType => 'AMF', nfStatus => 'REGISTERED',
        ipv4Addresses => ['127.0.0.1'], nfServices => [{ serviceInstanceId => 'bc', serviceName => 'namf-mbs-bc', scheme => 'http',
            nfServiceStatus => 'REGISTERED', ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{amf}{port} }] }] }] }];
});
my $contexts = 0;
role(amf => sub { my ($r) = @_;
    return [shift(@update_statuses) // 204] if $r->{path} =~ m{/update$};
    return [204] if $r->{method} eq 'DELETE';
    return [201, { mbsSessionId => { tmgi => tmgi($r->{json}{mbsSessionId}{tmgi}{mbsServiceId}) }, mbsContextRef => 'ctx-' . ++$contexts },
        'location', at('amf') . "/namf-mbs-bc/v1/mbs-contexts/ctx-$contexts"];
});
role(af => sub { [204] });
role(smf => sub { [204] });

my $SESSIONS = '/nmbsmf-mbssession/v1/mbs-sessions';
my $SMF = 'aaaaaaaa-3112-4000-8000-000000000001';
sub create { # SERVICE BROADCAST|MULTICAST MEMBERS...
    my ($service, $type, %more) = @_;
    return ask('POST', $SESSIONS, { mbsSession => { mbsSessionId => { tmgi => tmgi($service) }, serviceType => $type, %more } });
}
sub created { my $r = create(@_); stop("no session: $r->{status}") unless $r->{status} eq '201'; return $r->{headers}{location} }
sub change { my ($session, %to) = @_; # PATH => VALUE
    return ask('PATCH', $session, [map { { op => 'replace', path => $_, value => $to{$_} } } sort keys %to])->{status};
}
sub said { my ($r) = @_; return "$r->{status}/" . ($r->{json}{cause} // 'none') }
sub subscribe { # FAMILY SERVICE PATH MEMBERS...: a subscription of the AF or, for `contexts`, of the SMF
    my ($family, $service, $path, @events) = @_;
    my $who = $family eq 'contexts' ? 'smf' : 'af';
    return ask('POST', $SESSIONS . ($who eq 'smf' ? '/contexts' : '') . '/subscriptions', { subscription => {
        nfcInstanceId => $SMF, defined $service ? (mbsSessionId => { tmgi => tmgi($service) }) : (),
        eventList => [map { ref $_ ? $_ : { eventType => $_ } } @events], notifyUri => at($who) . "/$path" } });
}
sub reports { # ROLE PATH SINCE: what a consumer was told, TYPE:VALUE
    my ($who, $path, $since) = @_;
    return join(',', map { map { report($_) } @{ $_->{json}{reportList} || $_->{json}{eventList}{eventReportList} || [] } } seen($who, qr{^/$path$}, $since)) || 'none';
}
sub report { my ($e) = @_;
    return "$e->{eventType}:" . ($e->{statusInfo} // $e->{broadcastDelStatus}
        // ($e->{qosInfo} ? flows($e->{qosInfo}{qosFlowsAddModRequestList}) : $e->{mbsServiceArea} ? $e->{mbsServiceArea}{taiList}[0]{tac} : 'none'));
}
sub flows { # QFI-5QI, with the guaranteed and the maximum downlink rate of a GBR one
    return join '+', map { my $g = $_->{qosFlowProfile}{gbrQosFlowInfo};
        "$_->{qfi}-$_->{qosFlowProfile}{'5qi'}" . ($g ? "-$g->{guaFbrDl}/$g->{maxFbrDl}" =~ s/ bps//gr : '') } @{ $_[0] || [] };
}
sub seconds { my ($t) = @_; # RFC 3339, in UTC
    return unless ($t // '') =~ /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)/;
    my ($y, $m, $d) = ($1 - ($2 < 3), ($2 + 9) % 12, $3);
    return (365 * $y + int($y / 4) - int($y / 100) + int($y / 400) + int((153 * $m + 2) / 5) + $d - 719469) * 86400 + $4 * 3600 + $5 * 60 + $6;
}
sub rfc3339 { return POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $_[0]) }

sub sessions { return scalar @{ ask('GET', $SESSIONS)->{json}{mbsSessions} || [] } }
sub tunnel { my ($r) = @_; # that the consumer is to send the media to
    my $t = ($r->{json}{mbsSession}{ingressTunAddr} || [])->[0] or return 'none';
    return "$t->{ipv4Addr}:$t->{portNumber}";
}
sub started { my ($service) = @_; # what an SMF is told at START
    my $r = ask('POST', "$SESSIONS/contexts/update", { nfcInstanceId => $SMF, mbsSessionId => { tmgi => tmgi($service) }, requestedAction => 'START' });
    my $ssm = $r->{json}{llSsm};
    return (start => $r->{status}, ll_ssm => $ssm ? "$ssm->{sourceIpAddr}{ipv4Addr}/$ssm->{destIpAddr}{ipv4Addr}" : 'none', c_teid => $r->{json}{cTeid} // 'none');
}

# --- a stand-in MB-UPF: PFCP (TS 29.244) ----------------------------------------------------------
# What it does is serve, refuse, ignore (the MBS IEs) or silent; `changes` is the cause that it
# answers to a Session Modification. It `started` at that time, and has
# an association or not.
my %mb_upf = (does => 'serve', deletes => 1, changes => 1, started => 1000, associated => 0);
my @pfcp; # the requests of the MB-SMF: [type, IEs], one that is sent again once
sub pfcp { my ($type) = @_; return map { $_->[1] } grep { $_->[0] == $type } @pfcp }
sub ie { my ($type, @value) = @_; my $v = join '', @value; return pack('nn', $type, length $v) . $v }
sub find { # IES TYPE...: the values of the IEs at this path
    my ($ies, $type, @path) = (shift // '', @_);
    my @found;
    while (length $ies >= 4) {
        my ($t, $length) = unpack 'nn', $ies;
        push @found, substr $ies, 4, $length if $t == $type;
        substr $ies, 0, 4 + $length, '';
    }
    return @path ? map { find($_, @path) } @found : @found;
}
sub mb_upf { # its port
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Proto => 'udp') || stop("no PFCP socket: $!");
    $datagram{ fileno $s } = $s;
    return $s->sockport;
}
my %seq;
sub on_pfcp {
    my ($s) = @_;
    my $from = recv($s, my $in, 65535, 0) // return;
    my ($flags, $type) = unpack 'CC', $in;
    my ($seq, $ies) = unpack 'a4a*', substr $in, $flags & 1 ? 12 : 4;
    push @pfcp, [$type, $ies] unless $seq{$seq}++;
    my $address = pack 'C4', 127, 0, 0, 1;
    my ($node, $recovery, $ok) = (ie(60, "\0", $address), ie(96, pack 'N', $mb_upf{started}), ie(19, "\1"));
    my ($seid, $out);
    if ($type == 1) { $out = $recovery }
    elsif ($type == 5) { $mb_upf{associated} = 1; $out = $node . $ok . $recovery }
    elsif ($type == 54 && $mb_upf{deletes}) { $seid = "\0" x 8; $out = $ok }
    elsif ($type == 52) { $seid = "\0" x 8; $out = ie(19, chr $mb_upf{changes}) }
    elsif ($type == 50 && $mb_upf{does} ne 'silent') {
        $seid = substr +(find($ies, 57))[0], 1, 8;
        $out = $node . (!$mb_upf{associated} ? ie(19, chr 72) : $mb_upf{does} eq 'refuse' ? ie(19, chr 73) . ie(114, "\0", pack 'n', 1) : $ok . ie(57, "\2", pack('NN', 0, 7), $address));
        if ($mb_upf{does} eq 'serve' && $mb_upf{associated}) { # 192.0.2.7:40007, and 192.0.2.7 to 232.1.2.3 with a C-TEID
            $out .= ie(8, ie(56, $_), ie(308, pack 'CnC4', 1, 40007, 192, 0, 2, 7)) for find($ies, 1, 56);
            $out .= ie(303, ie(306, pack 'CNC5C5', 0, 16909060, 4, 232, 1, 2, 3, 4, 192, 0, 2, 7)) if grep { 1 & ord } find($ies, 300, 307);
        }
    }
    return unless defined $out;
    $out = ($seid // '') . $seq . $out;
    send $s, pack('CCn', defined $seid ? 0x21 : 0x20, $type + 1, length $out) . $out, 0, $from;
}

# A broadcast session that the AMF has a context of, and the URI for its notifications.
my $AREA = tac('000001');
sub broadcast { my ($service) = @_;
    created($service, 'BROADCAST', mbsServiceArea => $AREA);
    my ($r) = (seen('amf', qr{/mbs-contexts$}))[-1] or stop('the AMF has no context');
    return $r->{json}{notifyUri};
}
my @GBR = (guarBitRate => '3 Mbps', maxBitRate => '5 Mbps');

# --- the cases ------------------------------------------------------------------------------------
sub case_qos_flows {
    start();
    my $r = create('311001', 'BROADCAST', mbsServiceArea => $AREA, mbsServInfo => { mbsMediaComps => { flow(1, 2, @GBR), flow(2, 7) } });
    my ($at_amf, @more) = seen('amf', qr{/mbs-contexts$});
    show(create => $r->{status}, contexts => $at_amf ? 1 + @more : 0);
    my $info = $at_amf->{json}{n2MbsSmInfo} || {};
    show(area => $at_amf->{json}{mbsServiceArea}{taiList}[0]{tac}, kind => $info->{ngapIeType},
        transfer => unpack 'H*', $at_amf->{part}{ $info->{ngapData}{contentId} // '' } // '');
}

sub case_bad_service_info {
    start();
    my $with = sub { said(create('311002', 'BROADCAST', mbsServiceArea => $AREA, @_)) };
    show(five_qi => $with->(mbsServInfo => { mbsMediaComps => { flow(1, 256) } }),
        gbr => $with->(mbsServInfo => { mbsMediaComps => { flow(1, 2) } }),
        area => $with->(mbsServiceArea => [1, 2, 3]), contexts => scalar(() = seen('amf', qr{/mbs-contexts$})));
    show(after => $with->(), contexts => scalar(() = seen('amf', qr{/mbs-contexts$})));
}

sub case_own_events {
    start();
    my @at = map { my $s = created($_, 'BROADCAST');
        my $r = subscribe('status', $_, $_, 'BROADCAST_DELIVERY_STATUS');
        stop("no subscription: $r->{status}") unless $r->{status} eq '201';
        $s } qw(31110a 31110b);
    for my $n (1, 0) {
        my $status = ask('DELETE', $at[$n])->{status};
        run(1);
        show(released => (qw(a b))[$n], status => $status, a => reports('af', '31110a'), b => reports('af', '31110b'));
    }
    my $s = created('31110c', 'BROADCAST');
    show(no_session => said(subscribe('status', undef, 'none', 'BROADCAST_DELIVERY_STATUS')),
        no_context_session => said(subscribe('contexts', undef, 'none', 'SESSION_RELEASE')),
        unknown => said(subscribe('contexts', '3111ff', 'none', 'SESSION_RELEASE')));
}

sub case_immediate_report {
    start();
    my $s = created('311201', 'MULTICAST', activityStatus => 'INACTIVE', mbsServiceArea => $AREA,
        mbsServInfo => { mbsMediaComps => { flow(1, 2, @GBR), flow(2, 7) } });
    my $r = subscribe('contexts', '311201', 'now', map { { eventType => $_, immediateReportInd => \'true' } } qw(QOS_INFO STATUS_INFO SERVICE_AREA_INFO));
    show(subscribe => $r->{status}, reports => join(',', map { report($_) } @{ $r->{json}{reportList} || [] }) || 'none');
    my $since = now;
    my $status = change($s, '/mbsServInfo/mbsMediaComps/2/mbsQoSReq/5qi' => 6);
    run(1);
    show(patch => $status, told => reports('smf', 'now', $since));
}

sub case_one_time {
    start();
    my $s = created('311202', 'MULTICAST', activityStatus => 'INACTIVE');
    my $r = subscribe('contexts', '311202', 'once', { eventType => 'STATUS_INFO', reportingMode => 'ONE_TIME' });
    my @status = map { my $x = change($s, '/activityStatus' => $_); run(1); $x } qw(ACTIVE INACTIVE);
    show(subscribe => $r->{status}, patches => join(',', @status), told => reports('smf', 'once'));
}

sub case_expiry {
    start(ARGS => ['--max-subscription-secs', 600]);
    my $s = created('311203', 'MULTICAST', activityStatus => 'INACTIVE');
    my $at = now;
    my $short = ask('POST', "$SESSIONS/contexts/subscriptions", { subscription => { nfcInstanceId => $SMF, mbsSessionId => { tmgi => tmgi('311203') },
        eventList => [{ eventType => 'STATUS_INFO' }], notifyUri => at('smf') . '/short', expiryTime => rfc3339($at + 5) } });
    my $long = subscribe('contexts', '311203', 'long', 'STATUS_INFO');
    my $expires = seconds($long->{json}{subscription}{expiryTime});
    change($s, '/activityStatus' => 'ACTIVE');
    run(7);
    change($s, '/activityStatus' => 'INACTIVE');
    run(1);
    my $uri = ($short->{headers}{location} // '') =~ m{([^/]+)$} ? "$SESSIONS/contexts/subscriptions/$1" : '/none';
    show(subscribe => "$short->{status},$long->{status}", without => defined $expires ? $expires - $at > 590 && $expires - $at <= 602 ? 'max' : 'other' : 'none',
        short => reports('smf', 'short'), long => reports('smf', 'long'), delete => ask('DELETE', $uri)->{status});
}

sub case_session_restart {
    start();
    my $uri = broadcast('311902');
    @update_statuses = (503);
    my $event = sub { my ($what, @nodes) = @_;
        return ask('POST', $uri, { mbsSessionId => { tmgi => tmgi('311902') }, operationEvents => [{ opEventType => 'NG_RAN_EVENT',
            ngranFailureEventList => [map { { ngranId => node($_), ngranFailureIndication => $what } } @nodes] }] })->{status} };
    my $updates = sub { seen('amf', qr{/mbs-contexts/ctx-1/update$}) };
    show(lost => $event->('NG_RAN_NOT_REACHABLE', '000001'), updates => do { run(2); scalar(() = $updates->()) });
    my $status = $event->('NG_RAN_RESTART_OR_START', '000001');
    run(5);
    my @u = $updates->();
    show(restarted => $status, updates => scalar @u, nodes => join('/', map { names($_->{json}{ranIdList}) } @u) || 'none',
        kind => join('/', map { $_->{json}{n2MbsSmInfo}{ngapIeType} // 'none' } @u) || 'none');
}

sub case_transport_request {
    start();
    my $uri = broadcast('311901');
    # BroadcastTransportRequestTransfer (TS 38.413): the TMGI, then a GTP tunnel at 10.0.0.9.
    my $asks = sub { my ($service) = @_;
        return ask('POST', $uri, { mbsSessionId => { tmgi => tmgi('311901') }, n2MbsSmInfoList => [{ ngapIeType => 'BC_TRA_REQ',
            ngapData => { contentId => 'n2-7' }, ranId => node('000001') }] }, 'n2-7' => pack 'H*', "00${service}00f110007c0a00000901020304") };
    my $r = $asks->('311901');
    my @info = @{ $r->{json}{n2MbsSmInfoList} || [] };
    show(answer => $r->{status}, kinds => join(',', map { $_->{ngapIeType} } @info) || 'none', nodes => names([map { $_->{ranId} } @info]),
        transfer => @info ? unpack('H*', $r->{part}{ $info[0]{ngapData}{contentId} } // '') : 'none');
    show(other_tmgi => $asks->('ffffff')->{status});
}

# A real UPF, which has no MB-UPF function (#3252): it refuses the N4mb session, or it ignores the
# MBS IEs and accepts. Either way the create fails, and nothing is left at either.
sub case_n4mb {
    my ($at, $port) = split /:/, $arg{upf};
    start(MB_UPF_ADDR => $at, UPF_PFCP_PORT => $port);
    my $upf = sub { metric('upf_pfcp_sessions', $arg{upf_metrics}) };
    run(20, sub { $upf->() ne 'none' }) || stop('the UPF does not run');
    my $before = $upf->();
    my $r = create('275901', 'MULTICAST');
    my $left = sessions();
    run(10, sub { $upf->() eq $before });
    show(create => said($r), sessions => $left, upf => "$before," . $upf->(), again => create('275901', 'MULTICAST')->{status},
        named => logged(qr/MBS support/) ? 'yes' : 'no');
}

# What the MB-SMF says without an MB-UPF: no address, and a warning at the start and at the create.
sub case_no_mb_upf {
    start();
    my $r = create('310701', 'MULTICAST', ingressTunAddrReq => \'true');
    show(create => $r->{status}, tunnel => tunnel($r), started('310701'),
        warned => logged(qr/MB_UPF_ADDR is not set/) . ',' . logged(qr/no MB-UPF is configured/));
}

# The N4mb session of a create at a stand-in MB-UPF: what is asked for, what is passed on, and
# that nothing is left of a create that the MB-UPF does not serve.
sub case_ingress {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf());
    my $r = create('310801', 'MULTICAST', ingressTunAddrReq => \'true', mbsServInfo => { mbsMediaComps => { flow(1, 2, @GBR), flow(2, 7) } });
    my @asked = pfcp(50);
    show(create => $r->{status}, tunnel => tunnel($r), establishments => scalar @asked);
    my $all = sub { join(',', map { unpack 'H*', $_ } find($asked[-1], @_)) || 'none' };
    show(session => $all->(300, 305), flags => $all->(300, 307), tunnels => $all->(1, 2, 308), qfis => $all->(7, 124), actions => $all->(3, 44));
    show(started('310801'));
    show(release => ask('DELETE', $r->{headers}{location} // '/none')->{status}, deletions => scalar(() = pfcp(54)));

    my (@failed, @deletions);
    for (['refuse', 1], ['ignore', 1], ['silent', 1], ['ignore', 0]) {
        my $before = () = pfcp(54);
        @mb_upf{qw(does deletes)} = @$_;
        push @failed, said(create('310802', 'BROADCAST'));
        push @deletions, (() = pfcp(54)) - $before;
    }
    show(refused => $failed[0], ignored => $failed[1], silent => $failed[2], undeleted => $failed[3], deletions => join(',', @deletions), sessions => sessions());
    @mb_upf{qw(does deletes)} = ('serve', 1);
    show(again => create('310802', 'BROADCAST')->{status}, action => unpack('H*', join '', find((pfcp(50))[-1], 3, 44)), sessions => sessions());
}

# The answers to a create: the lifetime of a TMGI that the MB-SMF allocated, the absolute URIs, and
# why there is no session. `n4mb` is what a consumer reads of the session at the MB-UPF.
sub case_create_answers {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf(), ARGS => ['--max-sessions', 2]);
    my $at = now;
    my $r = ask('POST', $SESSIONS, { mbsSession => { tmgiAllocReq => \'true', serviceType => 'MULTICAST' } });
    my $s = $r->{json}{mbsSession};
    my $ends = seconds($s->{expirationTime});
    my $uri = sub { my ($r) = @_; ($r->{headers}{location} // 'none') =~ s{[^/]+$}{ID}r };
    show(allocated => $r->{status}, tmgi => ($s->{tmgi}{mbsServiceId} // 'none') eq $s->{mbsSessionId}{tmgi}{mbsServiceId} ? 'same' : 'other',
        lifetime => defined $ends ? abs($ends - $at - 3600) <= 2 ? 3600 : 'other' : 'none', location => $uri->($r));
    my $n4mb = ask('GET', $r->{headers}{location})->{json}{n4mbSession};
    show(named => ($r = create('312001', 'MULTICAST'))->{status}, lifetime => $r->{json}{mbsSession}{expirationTime},
        subscription => $uri->(subscribe('subscriptions', '312001', 'n', 'BROADCAST_DELIVERY_STATUS')), n4mb => join(',', sort keys %{ $n4mb || {} }) || 'none');
    show(duplicate => said(create('312001', 'MULTICAST')), full => said(create('312002', 'MULTICAST')), sessions => sessions());
}

# The MB-UPF restarts: its heartbeats say so, and it gets the session again with its addresses.
sub case_mb_upf_restart {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf());
    my $created = create('311301', 'MULTICAST')->{status};
    run(15, sub { pfcp(1) });
    show(create => $created, heartbeat => pfcp(1) ? 'yes' : 'no', associations => scalar(() = pfcp(5)));
    @mb_upf{qw(started associated)} = (2000, 0);
    run(30, sub { pfcp(50) >= 2 });
    run(1);
    my @asked = pfcp(50);
    my $again = sub { @asked > 1 ? join(',', map { unpack 'H*', $_ } find($asked[-1], @_)) : 'none' };
    show(associations => scalar(() = pfcp(5)), establishments => scalar @asked, flags => $again->(300, 307),
        transport => $again->(300, 306), tunnel => $again->(1, 2, 308));
    show(started('311301'), new => create('311302', 'MULTICAST')->{status});
}

# What the last Session Modification changes in the first FAR.
sub changed {
    my @asked = pfcp(52);
    my ($far) = find($asked[-1], 10);
    my $all = sub { join(',', map { unpack 'H*', $_ } find($far, @_)) || 'none' };
    return (changes => scalar @asked, action => $all->(44), added => $all->(302, 84), removed => $all->(304, 309));
}

# The tunnels of gNBs: one comes with the answer to the setup, one with a transport request. A gNB
# that is lost is taken out.
sub case_ran_tunnels {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf());
    my $uri = broadcast('311801');
    my $says = sub { my ($kind, $gnb, $transfer) = @_;
        return ask('POST', $uri, { mbsSessionId => { tmgi => tmgi('311801') }, n2MbsSmInfoList => [{ ngapIeType => $kind,
            ngapData => { contentId => 'n2-7' }, ranId => node($gnb) }] }, 'n2-7' => pack 'H*', $transfer) };
    # MBSSessionSetupOrModResponseTransfer (TS 38.413): a GTP tunnel at 10.0.0.9.
    my $status = $says->('MBS_SES_RSP', '000001', '400f800a00000901020304')->{status};
    run(10, sub { pfcp(52) >= 1 });
    show(setup => $status, changed());
    my $asks = sub { my ($gnb, $teid) = @_;
        my $r = $says->('BC_TRA_REQ', $gnb, "0031180100f110007c0a000008$teid");
        return join('/', $r->{status}, map { $_->{ngapIeType} } @{ $r->{json}{n2MbsSmInfoList} || [] }) };
    show(transport => $asks->('000002', '05060708'), changed());
    $mb_upf{changes} = 75;
    show(refused => $asks->('000003', '090a0b0c'));
    $mb_upf{changes} = 1;
    my $before = () = pfcp(52);
    $status = ask('POST', $uri, { mbsSessionId => { tmgi => tmgi('311801') }, operationEvents => [{ opEventType => 'NG_RAN_EVENT',
        ngranFailureEventList => [map { { ngranId => node($_), ngranFailureIndication => 'NG_RAN_NOT_REACHABLE' } } qw(000001 000002)] }] })->{status};
    run(10, sub { pfcp(52) > $before });
    show(lost => $status, changed());
}

# A session that its AF changes: at the MB-UPF, or not at all, and at the AMF.
sub case_session_change {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf());
    my $s = created('310901', 'MULTICAST', mbsServInfo => { mbsMediaComps => { flow(1, 2, @GBR) } });
    for (qw(INACTIVE ACTIVE)) { show(activity => $_, status => change($s, '/activityStatus' => $_), changed()) }
    my $rate = sub { my $status = change($s, '/mbsServInfo/mbsMediaComps/1/mbsQoSReq/maxBitRate' => $_[0]);
        my $r = subscribe('contexts', '310901', 'now', { eventType => 'QOS_INFO', immediateReportInd => \'true' });
        return (status => $status, flows => join ',', map { report($_) } @{ $r->{json}{reportList} || [] }) };
    show(rate => '8', $rate->('8 Mbps'), mbr => join(',', map { unpack 'H*', $_ } find((pfcp(52))[-1], 14, 26)) || 'none');
    $mb_upf{changes} = 75;
    show(rate => '9', $rate->('9 Mbps'));
    $mb_upf{changes} = 1;

    $s = created('310902', 'BROADCAST', mbsServiceArea => $AREA);
    my $status = change($s, '/mbsServiceArea' => tac('000002'));
    run(10, sub { seen('amf', qr{/update$}) });
    my @u = seen('amf', qr{/update$});
    show(area => $status, updates => scalar @u, at_amf => $u[0]{json}{mbsServiceArea}{taiList}[0]{tac}, kind => $u[0]{json}{n2MbsSmInfo}{ngapIeType});
}

# A Session Deletion that is not answered goes out again, until it is.
sub case_deletion_retry {
    start(MB_UPF_ADDR => '127.0.0.1', UPF_PFCP_PORT => mb_upf());
    my $s = created('312201', 'MULTICAST');
    $mb_upf{deletes} = 0;
    show(release => ask('DELETE', $s)->{status}, sessions => sessions(), deletions => scalar(() = pfcp(54)));
    $mb_upf{deletes} = 1;
    run(30, sub { pfcp(54) >= 2 });
    run(12);
    show(deletions => scalar(() = pfcp(54)));
}

# What the NRF has about the MB-SMF: what it serves, and a multicast session that is not in its
# TMGI range, for as long as there is one.
sub case_served {
    start(SERVED => '{slices: [{s_nssai: {sst: 1}, dnn: [tv]}], tmgi: {start: "311600", end: "3116ff"}, '
        . 'tai: [{plmn_id: {mcc: "001", mnc: "01"}, tac: ["000001"]}]}');
    my $info = $profile->{mbSmfInfo} || {};
    my ($slice, $range) = map { $info->{$_}{1} || {} } qw(sNssaiInfoList tmgiRangeList);
    show(sst => $slice->{sNssai}{sst}, dnn => $slice->{dnnInfoList}[0]{dnn}, tac => $info->{taiList}[0]{tac},
        tmgis => ($range->{mbsServiceIdStart} // '') . '-' . ($range->{mbsServiceIdEnd} // ''));
    my $r = ask('POST', '/nmbsmf-tmgi/v1/tmgi', { tmgiNumber => 1 });
    show(allocate => $r->{status}, tmgi => ($r->{json}{tmgiList}[0]{mbsServiceId} // '') =~ /^3116[0-9a-f]{2}$/i ? 'in' : 'out');
    my $listed = sub { join(',', sort map { $_->{mbsSessionId}{tmgi}{mbsServiceId} } values %{ $profile->{mbSmfInfo}{mbsSessionList} || {} }) || 'none' };
    my $before = $listed->();
    my @at = map { created($_, 'MULTICAST') } qw(311601 311500);
    run(10, sub { $listed->() ne 'none' });
    run(1);
    show(before => $before, created => $listed->());
    my $status = ask('DELETE', $at[1])->{status};
    run(10, sub { $listed->() eq 'none' });
    show(release => $status, listed => $listed->());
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
    show(time => join ',', map { seconds($_) } '1970-01-01T00:00:00Z', '2024-02-29T12:00:01.5Z', rfc3339(1766624400));
}

my $run = main->can("case_" . $case =~ tr/-/_/r) or die "no case $case\n";
$run->();
