import assert from 'node:assert/strict'

export async function verifyInboxRules(page, phone = false) {
  const drawer = page.getByRole('button', { name: 'Mailboxes', exact: true })
  const navigation = page.getByRole('navigation', { name: 'Mail folders' })
  if (phone) await drawer.click()
  const trigger = navigation.getByRole('button', { name: 'Rules', exact: true })
  await trigger.click()
  const dialog = page.getByRole('dialog', { name: 'Rules', exact: true })
  const button = name => dialog.getByRole('button', { name, exact: true })
  const close = button('Close rules')
  await dialog.waitFor()
  await button('New rule').click()
  if (phone) {
    await button('Save rule').waitFor()
    const save = await button('Save rule').boundingBox()
    assert(save && save.y >= 0 && save.y + save.height <= page.viewportSize().height)
  }
  await dialog.getByLabel('Rule name').fill('Invoice filing')
  await button('Save rule').click()
  await dialog.getByRole('alert').getByText(/at least one condition/).waitFor()
  await dialog.getByLabel('Verified sender').fill('billing@example.test')
  await dialog.getByLabel('Subject contains').fill('rule browser fixture invoice')
  await dialog.getByLabel('Move to').selectOption('archive')
  await dialog.getByRole('checkbox', { name: 'Mark as read' }).check()
  await button('Save rule').click()
  await dialog.getByText('Archive · Mark as read', { exact: true }).waitFor()

  if (!phone) {
    await button('New rule').click()
    await dialog.getByLabel('Rule name').fill('Read notes')
    await dialog.getByLabel('Subject contains').fill('rule browser fixture note')
    await dialog.getByRole('checkbox', { name: 'Flag' }).check()
    await button('Save rule').click()
    await button('Move Read notes up').click()
    await dialog.getByText('Rule order saved.', { exact: true }).waitFor()
    const list = dialog.getByRole('list', { name: 'Rule order' })
    assert.equal(await list.getByRole('heading').first().innerText(), 'Read notes')
    await button('Pause Invoice filing').click()
    await dialog.getByText('Paused', { exact: true }).waitFor()
    await button('Enable Invoice filing').click()
    await button('Pause Invoice filing').waitFor()
    await button('Edit Read notes').click()
    assert.equal(await dialog.getByLabel('Subject contains').inputValue(), 'rule browser fixture note')
    await page.keyboard.press('Escape')
    await button('New rule').waitFor()
  }

  await close.click()
  await dialog.waitFor({ state: 'hidden' })
  await page.waitForFunction((mobile) => {
    const active = document.activeElement
    return mobile ? active?.getAttribute('aria-controls') === 'mailNavigation' : active?.textContent?.trim() === 'Rules'
  }, phone)
  if (phone) await drawer.click()
  await trigger.click()
  await button('Edit Invoice filing').waitFor()
  for (const name of phone ? ['Invoice filing'] : ['Invoice filing', 'Read notes']) {
    await button('Delete ' + name).click()
    await button('Delete rule').click()
    await button('Edit ' + name).waitFor({ state: 'hidden' })
  }
  await dialog.getByText(/No rules yet/).waitFor()
  await close.click()
  await dialog.waitFor({ state: 'hidden' })
  if (phone) await drawer.click()
  const more = navigation.locator('summary', { hasText: 'More views' })
  const snoozed = navigation.getByRole('button', { name: 'Snoozed', exact: true })
  assert.equal(await snoozed.isVisible(), false)
  await more.click()
  await snoozed.waitFor()
  await more.click()
  if (phone) await drawer.click()
}
