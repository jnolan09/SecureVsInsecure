const name = new URLSearchParams(location.hash.slice(1)).get('name');
// Vulnerability 4: DOM XSS - location.hash written with innerHTML
if (name) document.getElementById('greeting').innerHTML = 'Welcome ' + name;