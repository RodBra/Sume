package underground

import "testing"

const sampleHTML = `
<section class="tgme_channel_history js-message_history">
  <div class="tgme_widget_message_wrap js-widget_message_wrap">
    <div class="tgme_widget_message js-widget_message" data-post="testchan/10" data-view="100">
      <div class="tgme_widget_message_text js-message_text" dir="auto">LockBit claims <b>ACME Corp</b> breach &amp; data leak.</div>
      <div class="tgme_widget_message_footer compact js-message_footer">
        <time datetime="2026-11-20T08:00:00+00:00" class="time">08:00</time>
      </div>
    </div>
  </div>
  <div class="tgme_widget_message_wrap js-widget_message_wrap">
    <div class="tgme_widget_message js-widget_message" data-post="testchan/11" data-view="80">
      <div class="tgme_widget_message_footer compact js-message_footer">
        <time datetime="2026-11-21T09:30:00+00:00" class="time">09:30</time>
      </div>
    </div>
  </div>
</section>`

func TestParseChannelExtractsText(t *testing.T) {
	msgs := ParseChannel([]byte(sampleHTML))
	if len(msgs) != 1 {
		t.Fatalf("esperava 1 mensagem (a de mídia pura é pulada), veio %d", len(msgs))
	}
	m := msgs[0]
	if m.ID != "testchan/10" {
		t.Errorf("ID = %q, queria testchan/10", m.ID)
	}
	if m.Link != "https://t.me/testchan/10" {
		t.Errorf("Link = %q", m.Link)
	}
	if m.Date != "2026-11-20" {
		t.Errorf("Date = %q, queria 2026-11-20", m.Date)
	}
	want := "LockBit claims ACME Corp breach & data leak."
	if m.Text != want {
		t.Errorf("Text = %q, queria %q (tags removidas, entidade decodificada)", m.Text, want)
	}
}

func TestParseChannelEmpty(t *testing.T) {
	if got := ParseChannel([]byte("<html><body>sem posts</body></html>")); len(got) != 0 {
		t.Errorf("esperava 0 mensagens, veio %d", len(got))
	}
}
