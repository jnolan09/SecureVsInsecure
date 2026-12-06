const name = new URLSearchParams(location.hash.slice(1)).get('name');
if (name) document.getElementById('greeting').innerHTML = 'Welcome ' + name;