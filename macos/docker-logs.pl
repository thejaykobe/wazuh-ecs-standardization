#!/usr/bin/perl
# Write Docker Desktop events and container output to files Wazuh can read. Docker Desktop keeps
# container logs inside its VM. Files use the same layout and format as Docker on Linux:
#   DIR/events.log   DIR/containers/<id>/<id>-json.log
# Usage: docker-logs.pl DIR DOCKER_BINARY [--no-container-logs]
use strict; use warnings; use JSON::PP; use Encode qw(decode); use IO::Select; use IO::Handle; use POSIX qw(WNOHANG); use File::Path qw(make_path remove_tree);
my ($dir, $docker, $opt) = @ARGV; die "usage: $0 DIR DOCKER_BINARY [--no-container-logs]\n" unless $dir && $docker && -x $docker;
my $output = ($opt // '') ne '--no-container-logs';
my $MAX_FILE = 20 * 1024 * 1024; my $MAX_LINE = 32 * 1024;
# Wazuh starts a new file at its end and looks for new files every 5s (set by install.sh). So create
# the file, then hold its lines until Wazuh has it open. Keep it a while after the container is gone.
my $HOLD = 12; my $LINGER = 60; my $MAX_HELD = 20000; my (%ready, %held, %gone);
my $json = JSON::PP->new->utf8->canonical; my $sel = IO::Select->new; my (%src, %following, $events);
umask 027; make_path("$dir/containers"); $SIG{PIPE} = 'IGNORE';
$SIG{TERM} = $SIG{INT} = sub { release($_) for keys %held; kill 'TERM', map { $_->{pid} } values %src; exit 0 };

sub put { my ($file, $line) = @_;
  rename $file, "$file.1" if (-s $file // 0) > $MAX_FILE;
  open my $f, '>>', $file or do { warn "$file: $!\n"; return }; print $f "$line\n"; close $f }

sub release { my ($id) = @_; my $l = delete $held{$id} or return; my $d = "$dir/containers/$id"; make_path($d); put("$d/$id-json.log", $_) for @$l }

# Start a command with stdout and stderr on separate pipes
sub start { my ($info, @cmd) = @_;
  pipe(my $or, my $ow) or die; pipe(my $er, my $ew) or die; my $pid = fork // die "fork: $!";
  if (!$pid) { $SIG{TERM} = $SIG{INT} = 'DEFAULT'; open STDOUT, '>&', $ow; open STDERR, '>&', $ew; exec @cmd; exit 127 }
  close $ow; close $ew;
  for ([$or, 'stdout'], [$er, 'stderr']) { my ($h, $s) = @$_; $sel->add($h); $src{fileno $h} = { %$info, stream => $s, pid => $pid, buf => '' } } }

sub follow { my ($id, $name, $since) = @_; return if !$output || $following{$id} || $id !~ /^[0-9a-f]{64}$/;
  $following{$id} = 2; my $d = "$dir/containers/$id"; make_path($d); delete $gone{$id};
  if (!-e "$d/$id-json.log") { if (open my $f, '>>', "$d/$id-json.log") { close $f } $ready{$id} = time + $HOLD }
  start({ kind => 'log', id => $id, name => $name }, $docker, 'logs', '--follow', '--timestamps', '--since', $since, $id) }

sub line { my ($s, $l) = @_; $l =~ s/\r$//;
  if ($s->{kind} eq 'log') {
    my ($time, $text) = $l =~ /^(\d{4}-\S+Z) ?(.*)$/s or return;
    $text = substr($text, 0, $MAX_LINE);
    push @{ $held{$s->{id}} }, $json->encode({ log => decode('UTF-8', $text) . "\n", stream => $s->{stream}, time => $time, attrs => { tag => $s->{name} } });
    release($s->{id}) if time >= ($ready{$s->{id}} // 0) || @{ $held{$s->{id}} } >= $MAX_HELD;
  } elsif ($s->{stream} eq 'stdout') {
    my $e = eval { $json->decode($l) } or return; put("$dir/events.log", $json->encode({ integration => 'docker', docker => $e }));
    return unless ($e->{Type} // '') eq 'container'; my $id = $e->{Actor}{ID} // '';
    follow($id, $e->{Actor}{Attributes}{name}, $e->{time}) if $e->{Action} eq 'start';
    $gone{$id} = time + $LINGER if $e->{Action} eq 'destroy' && $id =~ /^[0-9a-f]{64}$/;
  } }

my ($since, $retry) = (time, 0);
while (1) {
  if (!$events && time >= $retry) {
    $retry = time + 5;
    if (system("'$docker' info >/dev/null 2>&1") == 0) {   # Docker Desktop may not be running
      $events = 1; start({ kind => 'events' }, $docker, 'events', '--since', $since, '--format', '{{json .}}');
      for (`'$docker' ps --no-trunc --format '{{.ID}} {{.Names}}'`) { chomp; my ($id, $name) = split / /, $_, 2; follow($id, $name, $since) }
      # Drop files of containers removed while this wasn't running
      my %have = map { chomp; $_ => 1 } my @all = `'$docker' ps -a --no-trunc --format '{{.ID}}'`;
      if ($? == 0) { for (glob "$dir/containers/*") { my ($id) = m{/([0-9a-f]{64})$} or next; remove_tree($_) unless $have{$id} || $gone{$id} } }
    } }
  for my $h ($sel->can_read(2)) {
    my $n = fileno $h; my $s = $src{$n}; my $got = sysread $h, $s->{buf}, 65536, length $s->{buf};
    while ($s->{buf} =~ s/^([^\n]*)\n//) { line($s, $1) }
    if (length $s->{buf} > 1024 * 1024) { line($s, $s->{buf}); $s->{buf} = '' }
    if (!$got) { line($s, $s->{buf}) if length $s->{buf}; $sel->remove($h); close $h; delete $src{$n};
      if ($s->{kind} eq 'log') { delete $following{$s->{id}} unless --$following{$s->{id}} }
      elsif ($s->{stream} eq 'stdout') { $events = 0; $since = time } } }
  for (keys %held) { release($_) if time >= ($ready{$_} // 0) }
  for (keys %gone) { next if time < $gone{$_} || $following{$_}; remove_tree("$dir/containers/$_"); delete $gone{$_}; delete $ready{$_} }
  1 while waitpid(-1, WNOHANG) > 0;
}
