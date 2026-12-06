const name = new URLSearchParams(location.hash.slice(1)).get('name');
if (name) document.getElementById('greeting').textContent = 'Welcome ' + name;