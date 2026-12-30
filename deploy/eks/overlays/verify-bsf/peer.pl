#!/usr/bin/perl
# Everything around one BSF, for verify-bsf: the NRF, the BSF, and the AF with its
# subscribers, on the loopback of one pod. It starts the BSF of the image itself, for each case.
# The case stop-ees runs in a container with the image of the EES, and starts that.
# Core Perl only (perl-base), so it runs in the stock BSF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   bsf=PATH        the BSF, or the EES (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration and log (/tmp/verify-bsf)
#   sbi=, metrics=PORT of the BSF (7815, 9090)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the BSF does not start or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (bsf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-bsf',
    sbi => 7815, metrics => 9090,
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

my $bsf; # its process ID
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; if ($bsf) { kill KILL => $bsf; waitpid $bsf, 0 } $? = $rc }

# --- JSON (RFC 8259), what the BSF sends ----------------------------------------------------------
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
my @seen; # the requests of the BSF: { role, at, method, path, priority, json, part }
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
    return unless $connection{ fileno $c->{socket} // -1 }; # the BSF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the BSF, or the answer to one of ours
    my ($c, $stream) = @_;
    my $s = delete $c->{stream}{$stream};
    my ($json, $part) = parts($s->{headers}, $s->{body});
    if ($c->{call}) {
        @{ $c->{call} }{qw(status json part headers done)} = ($s->{headers}{':status'}, $json, $part, $s->{headers}, now);
        return hang_up($c);
    }
    my $r = { role => $c->{role}{name}, at => now, method => $s->{headers}{':method'},
        priority => $s->{headers}{'3gpp-sbi-message-priority'},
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
    my $type = $method eq 'PATCH' ? 'application/merge-patch+json' : 'application/json';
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

# --- the BSF -----------------------------------------------------------------------------------
sub start { # MORE: other lines for `bsf` in its configuration
    my ($more) = @_;
    stop("something listens on port $SBI") if listening();
    mkdir $arg{dir};
    open my $f, '>', "$arg{dir}/bsf.yaml" or stop("$arg{dir}: $!");
    print $f "bsf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: $SBI\n    client:\n      nrf:\n        - uri: ", at('nrf'), "\n", $more // '';
    close $f;
    launch('-c', "$arg{dir}/bsf.yaml");
}
sub launch { # ARGUMENTS of the program
    my @arguments = @_;
    unlink "$arg{dir}/bsf.log";
    $bsf = fork // stop("fork: $!");
    if (!$bsf) {
        delete $ENV{$_} for grep { /^(BSF|PCF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        %ENV = (%ENV, NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
            BSF_METRICS_PORT => $METRICS, EES_METRICS_PORT => $METRICS, NEXTGCORE_METRICS_BIND => '127.0.0.1');
        open STDOUT, '>>', "$arg{dir}/bsf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{bsf} } $arg{bsf}, @arguments or POSIX::_exit(127);
    }
    run(30, sub { waitpid($bsf, POSIX::WNOHANG()) == 0 or stop('the BSF ended'); seen('nrf', qr{/nf-instances/}) && listening() })
        || stop('the BSF did not start');
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }

# --- the NFs around it ----------------------------------------------------------------------------
role(nrf => sub { my ($r) = @_; return $r->{method} eq 'PUT' ? [201, $r->{json}] : [204] });
role(consumer => sub { return [204] });
role(pcf => sub { return [204] });

my $BSF = '/nbsf-management/v1';
my $SUPI = 'imsi-001010000003013';
my @EVENTS = qw(PCF_PDU_SESSION_BINDING_REGISTRATION PCF_UE_BINDING_REGISTRATION);
my @PCF = ([{ ipv4Address => '10.0.0.13', port => 7777 }], pcfSetId => 'set1.pcfset.5gc.mnc001.mcc001', bindLevel => 'NF_SET');
my %SESSION = (supi => $SUPI, dnn => 'internet', snssai => { sst => 1 }, ipv4Addr => '10.45.30.13', ipv6Prefix => '2001:db8:3013::/64',
    pcfIpEndPoints => @PCF);
sub posts { # PATH BODY: where the resource is
    my $r = ask('POST', "$BSF/$_[0]", $_[1]);
    stop("not created: $r->{status}") unless $r->{status} eq '201';
    return $r;
}
sub pair { return { snssai => { sst => 1 }, dnn => $_[0] } }
sub subscription { return { supi => $SUPI, notifUri => at('consumer') . '/notify', notifCorreId => 'c-1', events => [@_],
    snssaiDnnPairs => pair('internet') } }
sub events { # of a BsfNotification: NAME[MEMBERS of the binding]
    my @e = map { my $i = ($_->{pcfForPduSessInfos} || [$_->{pcfForUeInfo}])->[0];
        ($_->{event} =~ /PDU_SESSION/ ? 'session[' : 'ue[') . join('+', sort keys %$i) . ']' } @{ $_[0]{eventNotifs} || [] };
    return join(',', @e) || 'none';
}

# --- the cases ------------------------------------------------------------------------------------
sub case_known {
    start();
    show(nothing_there => events(posts('subscriptions', subscription(@EVENTS))->{json}));
    posts('pcfBindings', \%SESSION);
    posts('pcf-ue-bindings', { supi => $SUPI, pcfForUeIpEndPoints => @PCF });
    my $s = posts('subscriptions', subscription(@EVENTS));
    show(both_there => events($s->{json}) =~ s/\[.*?\]//gr);
    show(replaced => events(ask('PUT', $s->{headers}{location}, subscription($EVENTS[1]))->{json}) =~ s/\[.*?\]//gr);
}

sub case_event {
    start();
    posts('subscriptions', subscription(@EVENTS));
    posts('pcfBindings', \%SESSION);
    posts('pcf-ue-bindings', { supi => $SUPI, pcfForUeIpEndPoints => @PCF });
    run(5, sub { seen('consumer', qr{^/notify}) >= 2 });
    show(told => $_) for sort map { events($_->{json}) } seen('consumer', qr{^/notify});
}

sub registers { my ($n, $dnn, $para) = @_; return { %SESSION, ipv4Addr => "10.45.30.$n", ipv6Prefix => "2001:db8:$n\::/64",
    dnn => $dnn, pcfFqdn => "pcf$n.example.com", suppFeat => \'"4"', paraCom => $para } }
sub case_same_pcf {
    start();
    show(first => ask('POST', "$BSF/pcfBindings", registers(1, 'internet', { supi => $SUPI }))->{status});
    my $r = ask('POST', "$BSF/pcfBindings", registers(2, 'ims', { supi => $SUPI }));
    show(other_dnn => $r->{status}, cause => $r->{json}{cause}, pcf => $r->{json}{pcfSmFqdn});
    show(per_dnn => ask('POST', "$BSF/pcfBindings", registers(3, 'ims', { supi => $SUPI, dnn => 'ims' }))->{status});
    my $other = 'imsi-001010000003016';
    my @calls = map { call('POST', "$BSF/pcfBindings", { %{ registers($_, 'internet', { supi => $other }) }, supi => $other }) } 100 .. 139;
    my %n;
    $n{ answer($_)->{status} }++ for @calls;
    show(at_once => scalar @calls, taken => $n{201}, refused => $n{403});
}

sub short { # of a BsfNotification: +session:DNN, -session:DNN, +pair:DNN, -pair:DNN or +ue
    return map {
        my $e = $_;
        ($e->{event} =~ /_DEREG/ ? '-' : '+') . ($e->{pcfForUeInfo} ? 'ue'
            : $e->{matchSnssaiDnns} ? 'pair:' . join('+', map { $_->{dnn} } @{ $e->{matchSnssaiDnns} })
            : 'session:' . $e->{pcfForPduSessInfos}[0]{dnn})
    } @{ $_[0]{eventNotifs} || [] };
}
sub told { # what the consumer was told, until a UE binding made now
    posts('pcf-ue-bindings', { supi => $SUPI, pcfForUeIpEndPoints => @PCF });
    my $all = sub { map { short($_->{json}) } sort { $a->{at} <=> $b->{at} } seen('consumer', qr{^/notify}) };
    run(10, sub { grep { $_ eq '+ue' } $all->() });
    return join(',', grep { $_ ne '+ue' } $all->()) || 'none';
}
sub session { my ($n, $dnn) = @_; return posts('pcfBindings', { %SESSION, ipv4Addr => "10.45.30.$n", ipv6Prefix => "2001:db8:$n\::/64",
    dnn => $dnn })->{headers}{location} }

sub case_pairs {
    start();
    my @session = map { "PCF_PDU_SESSION_BINDING_$_" } qw(REGISTRATION DEREGISTRATION);
    my $none = subscription(@session);
    delete $none->{snssaiDnnPairs};
    my $r = ask('POST', "$BSF/subscriptions", $none);
    show(no_pair => $r->{status}, cause => $r->{json}{cause});
    posts('subscriptions', { %{ subscription(@session, $EVENTS[1]) }, addSnssaiDnnPairs => [pair('ims')], gpsi => 'msisdn-1' });
    my @at = map { session($_, (qw(internet ims edge))[$_ - 1]) } 1 .. 3;
    posts('pcfBindings', { %SESSION, ipv4Addr => '10.45.30.4', gpsi => 'msisdn-2' });
    ask('DELETE', $_) for @at;
    show(told => told());
}

sub case_combination {
    start();
    my @pair = map { "SNSSAI_DNN_BINDING_$_" } qw(REGISTRATION DEREGISTRATION);
    my $s = ask('POST', "$BSF/subscriptions", subscription(@pair, 'A_LATER_EVENT', $EVENTS[1]));
    show(subscribed => $s->{status}, later_event => (grep { $_ eq 'A_LATER_EVENT' } @{ $s->{json}{events} || [] }) ? 'taken' : 'left_out');
    my @calls = map { call('POST', "$BSF/pcfBindings", { %SESSION, ipv4Addr => "10.45.30.$_", ipv6Prefix => "2001:db8:$_\::/64" }) } 100 .. 139;
    my @at = map { answer($_)->{headers}{location} } @calls;
    my $late = ask('POST', "$BSF/subscriptions", { %{ subscription(@pair) }, notifUri => at('consumer') . '/late' });
    show(known => join(',', short($late->{json})) || 'none');
    answer($_) for map { call('DELETE', $_) } @at;
    show(sessions => scalar @at, told => told());
}

sub case_consumers {
    start();
    my ($profile) = map { $_->{json} } grep { $_->{method} eq 'PUT' } seen('nrf', qr{/nf-instances/});
    show(allowed => join ',', sort @{ $profile->{nfServices}[0]{allowedNfTypes} });
}

sub metric { my ($series) = @_; # its value, or none
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$METRICS", Timeout => 3) or return 'none';
    print $s "GET /metrics HTTP/1.0\r\nHost: nf\r\n\r\n";
    local $/;
    return (<$s> // '') =~ /^\Q$series\E (\S+)$/m ? $1 : 'none';
}

# Two bindings of each kind. The PCF says that the first one of each is not valid any more.
sub case_stale {
    start("  stale_registration:\n    check_interval: 60\n");
    my @clean_up = (suppFeat => \'"100"', cleanUpCallbackUri => at('pcf') . '/stale');
    my %body = (pcfBindings => sub { return { %SESSION, ipv4Addr => "10.45.32.$_[0]", ipv6Prefix => "2001:db8:32$_[0]\::/64" } },
        'pcf-ue-bindings' => sub { return { supi => "imsi-00101000000321$_[0]", pcfForUeIpEndPoints => @PCF } },
        'pcf-mbs-bindings' => sub { return { mbsSessionId => { tmgi => { mbsServiceId => \"\"32100$_[0]\"", plmnId => { mcc => \'"001"', mnc => \'"01"' } } },
            pcfFqdn => 'pcf.example.com' } });
    my (@ended, %asked);
    role(pcf => sub { my ($r) = @_;
        my @ids = @{ $r->{json}{bindingIds} || [] };
        $asked{$_}++ for @ids;
        return [200, { invalidBindingIds => [grep { my $id = $_; grep { $_ eq $id } @ended } @ids] }];
    });
    my %at;
    for my $kind (sort keys %body) {
        $at{$kind} = [map { posts($kind, { %{ $body{$kind}->($_) }, @clean_up })->{headers}{location} } 1, 2];
        push @ended, $at{$kind}[0] =~ m{([^/]+)$};
    }
    run(120, sub { keys %asked >= 6 });
    run(2);
    for my $kind (sort keys %at) {
        my ($name) = { pcfBindings => 'pdu', 'pcf-ue-bindings' => 'ue', 'pcf-mbs-bindings' => 'mbs' }->{$kind};
        my ($of) = "{binding=\"$name\"}";
        # Only the ID that the PCF called invalid is not found any more.
        my @left = map { ask('DELETE', $_)->{status} } @{ $at{$kind} };
        show(kind => $name, asked => scalar(grep { $asked{ s{.*/}{}r } } @{ $at{$kind} }), delete => join('/', @left),
            unanswered => metric("bsf_pcf_bindings_unanswered$of"));
    }
}

sub pauses { # FIRST: an answer to the first request, then 503 with a pause of 10 s. A DELETE is taken.
    my ($first) = @_;
    my $n = 0;
    return sub { my ($r) = @_;
        return [204] if $r->{method} eq 'DELETE';
        return $first->($r) unless $n++;
        $r->{refused} = 1;
        return [503, { status => 503 }, 'retry-after', 10];
    };
}
# Stops the program while each of ROLES has asked it for a pause, within SECS. A second and a half
# is longer than the time between two heartbeats, so one of them was held back.
sub stops_in_a_pause {
    my ($secs, @roles) = @_;
    my $paused = sub {
        my ($last) = sort { $b <=> $a } map { $_->{at} } grep { $_->{refused} } seen($_[0], qr/./);
        return $last && now - $last > 1.5 && now - $last < 8;
    };
    run($secs, sub { @roles == grep { $paused->($_) } @roles }) or stop('no pause of ' . join ' ', grep { !$paused->($_) } @roles);
    kill TERM => $bsf;
    my $ended = run(8, sub { waitpid($bsf, POSIX::WNOHANG()) != 0 });
    undef $bsf if $ended;
    for my $role (@roles) {
        my @delete = grep { $_->{method} eq 'DELETE' } seen($role, qr/./);
        show(at => $role, delete => scalar @delete, priority => @delete ? $delete[0]{priority} : undef);
    }
    show(ended => $ended ? 'yes' : 'no');
}
my $REGISTERS = sub { my ($r) = @_; return [201, { %{ $r->{json} }, heartBeatTimer => 1 }, 'location', at('nrf') . $r->{path}] };

sub case_stop {
    role(nrf => pauses($REGISTERS));
    start();
    stops_in_a_pause(20, 'nrf');
}
# The EES updates its registration at the ECS each minute.
sub case_stop_ees {
    role(nrf => pauses($REGISTERS));
    role(ecs => pauses(sub { my ($r) = @_; return [201, $r->{json}, 'location', at('ecs') . "$r->{path}/1"] }));
    mkdir $arg{dir};
    launch('-c', '/nonexistent', '--sbi-addr', '127.0.0.1', '--sbi-port', $SBI, '--ees-id', 'ees-verify',
        '--nrf-uri', at('nrf'), '--ecs-uri', at('ecs'));
    stops_in_a_pause(90, 'nrf', 'ecs');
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
}

my $run = main->can("case_" . $case =~ tr/-/_/r) or die "no case $case\n";
$run->();
