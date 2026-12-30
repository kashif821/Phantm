<?php
namespace App\Tools;
use function system as shell_out;
use Foo\Shell as Sh;
use PDO;

function run($cmd, $url) {
    // system($cmd);
    $s = 'system($cmd)';
    shell_out($cmd);
    \system($cmd);
    `ls $cmd`;
    include $cmd;
    unserialize($cmd);
    $pdo = new PDO($dsn, $user, $pass);
    $pdo->query($cmd);
    Sh::run($cmd);
    Foo\danger($cmd);
    file_get_contents($url);
}
