#!/usr/bin/perl
# The case `replacement` of verify-nssf (#2994), in the pod of nssf-verify. It starts an NSSF of
# its own there, with a file of replaced S-NSSAIs and a state file, and is the consumer that
# subscribed to them. Core Perl only (perl-base), and curl; no privilege.
#
#   replacement.pl [nssf=PATH] [dir=PATH] [port=PORT]     the consumer listens on PORT + 1
#
# It prints a line for each step and judges nothing; cases.txt has what they must be:
#   1  the status of the subscription
#   2  how many notifications came while nothing was replaced
#   3  the altNssai of those that came after an entry was put into the file
#   4  how many came after a restart of the NSSF
#   5  the altNssai of those that came after the entry was taken out
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my %arg = (nssf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-nssf', port => 7813, map { split /=/, $_, 2 } @ARGV);
my ($dir, $port, $peer) = ($arg{dir}, $arg{port}, $arg{port} + 1);
my $main = $$;
my ($nssf, $consumer);
END { my $rc = $?; if ($$ == $main) { kill KILL => $_ for grep { $_ } $nssf, $consumer } $? = $rc }
sub stop { print 'error=', join('_', split ' ', $_[0]), "\n"; exit 1 }
sub put { my ($name, $text) = @_; open my $f, '>', "$dir/$name" or stop("$name: $!"); print $f $text; close $f }

# The file is changed as the kubelet changes that of a ConfigMap: a new directory, and `..data`
# is a link to it that is replaced at once.
my $version = 0;
sub replaced {
    my ($text) = @_;
    my $new = '..' . $version++;
    mkdir "$dir/files/$new";
    put("files/$new/slices.yaml", $text);
    symlink $new, "$dir/files/..new" or stop("link: $!");
    rename "$dir/files/..new", "$dir/files/..data" or stop("rename: $!");
}

# --- the consumer: an HTTP/2 server (RFC 9113) that keeps the bodies and answers 204 ------------
sub frame { my ($type, $flags, $stream, $data) = @_; return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data }
sub take { my ($s, $n) = @_; my $got = ''; while (length $got < $n) { read($s, $got, $n - length $got, length $got) or exit } return $got }
sub consume {
    my ($s) = @_;
    my %body;
    take($s, 24); # the preface
    syswrite $s, frame(4, 0, 0, '');
    while (1) {
        my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', take($s, 9);
        my $data = take($s, $high << 16 | $low);
        syswrite $s, frame(4, 1, 0, '') if $type == 4 && !($flags & 1);
        syswrite $s, frame(6, 1, 0, $data) if $type == 6 && !($flags & 1);
        next if $type > 1; # not DATA and not HEADERS
        $body{$stream} .= $data if $type == 0;
        next unless $flags & 1; # the end of the request
        open my $f, '>>', "$dir/told" or exit;
        syswrite $f, ($body{$stream} // '') . "\n";
        syswrite $s, frame(1, 5, $stream, "\x89"); # :status 204 of the static table (RFC 7541)
    }
}
sub told { my @lines; if (open my $f, "<", "$dir/told") { chomp(@lines = <$f>) } return @lines }

sub start {
    $nssf = fork // stop("fork: $!");
    if (!$nssf) {
        delete $ENV{$_} for grep { /^(NSSF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        $ENV{NEXTGCORE_SBI_PROFILE} = 'dev';
        open STDOUT, '>>', "$dir/nssf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{nssf} } $arg{nssf}, '-c', "$dir/nssf.yaml", '--state-file', "$dir/state.json" or POSIX::_exit(127);
    }
    for (1 .. 60) {
        return if IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port);
        stop('the NSSF ended') if waitpid($nssf, POSIX::WNOHANG());
        select undef, undef, undef, 0.5;
    }
    stop('the NSSF did not start');
}
# The altNssai of the notifications after the first COUNT, once one is there or after 15 s; and
# three seconds more, for one too many.
sub after {
    my ($count) = @_;
    for (1 .. 15) { last if told() > $count; sleep 1 }
    sleep 3;
    my @new = told();
    splice @new, 0, $count;
    return join('+', map { /"altNssai":(\[.*?\])/ ? $1 : 'other' } @new) || 'none';
}

mkdir $dir;
unlink map { "$dir/$_" } qw(told state.json nssf.log);
unlink glob("$dir/files/..*/slices.yaml"), "$dir/files/..data", "$dir/files/..new", "$dir/files/slices.yaml";
mkdir "$dir/files";
replaced("[]\n");
symlink '..data/slices.yaml', "$dir/files/slices.yaml" or stop("link: $!");
put('nssf.yaml', <<"YAML");
nssf:
  sbi:
    server:
      - address: 127.0.0.1
        port: $port
    oauth2:
      require: false
  snssai_replacement_file: $dir/files/slices.yaml
YAML

my $listener = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $peer, Listen => 8, ReuseAddr => 1) or stop("port $peer: $!");
$consumer = fork // stop("fork: $!");
if (!$consumer) {
    $SIG{CHLD} = 'IGNORE';
    while (1) { my $s = $listener->accept or next; my $pid = fork; next if $pid; close $listener; consume($s) }
}
close $listener;

start();
put('subscription.json', <<"JSON");
{"nfNssaiAvailabilityUri":"http://127.0.0.1:$peer/told","event":"SNSSAI_REPLACEMENT_REPORT","supportedFeatures":"40","nsrpSubscribeInfo":{"snssaiToSubscribe":[{"sst":1,"sd":"000001"}],"nfType":"AMF","nfId":"aaaaaaaa-2994-4000-8000-000000000001"}}
JSON
print scalar(qx(curl -sS --http2-prior-knowledge --max-time 10 -o $dir/answer.json -w '%{http_code}' -H 'Content-Type: application/json' --data \@$dir/subscription.json http://127.0.0.1:$port/nnssf-nssaiavailability/v1/nssai-availability/subscriptions)), "\n";
sleep 3;
print scalar(my @none = told()), "\n";
replaced("- { snssai: { sst: 1, sd: '000001' }, alternative: { sst: 2 } }\n");
print after(0), "\n";
my $count = told();
kill TERM => $nssf;
waitpid $nssf, 0;
start();
sleep 5;
print told() - $count, "\n";
$count = told();
replaced("[]\n");
print after($count), "\n";
