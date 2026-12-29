// Like a card without reloading the page
document.querySelectorAll('form[action^="/like/"]').forEach(form => {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = form.querySelector('button');
    try {
      const reply = await fetch(form.action, { method: 'POST', headers: { 'X-Fetch': '1' } });
      const data = await reply.json();
      button.textContent = '❤️ ' + data.count;
      button.classList.toggle('liked', Boolean(data.liked));
    } catch (error) {
      form.submit(); // if something fails, like the normal way
    }
  });
});
