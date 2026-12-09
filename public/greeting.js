const name = new URLSearchParams(location.hash.slice(1)).get('name');
// Fix 4: textContent treats the name as text, not HTML
if (name) document.getElementById('greeting').textContent = 'Welcome ' + name;