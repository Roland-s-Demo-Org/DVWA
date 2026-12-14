<?php
header("Content-Type: application/json; charset=UTF-8");

if (array_key_exists ("callback", $_GET)) {
	$callback = $_GET['callback'];
} else {
	return "";
}

$outp = array ("answer" => "15");

// XSS mitigation: Escape the callback parameter using htmlentities with ENT_QUOTES
// to prevent malicious scripts from being injected through user-controlled input
echo htmlentities($callback, ENT_QUOTES) . "(".json_encode($outp).")";
?>
