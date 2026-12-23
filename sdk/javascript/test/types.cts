// The same with `require`. See types.mts.
import wardfix = require('wardfix-sdk');

async function main(): Promise<void> {
  const client = await wardfix.Client.open({ version: '1.0.0' });
  const user: wardfix.User = await client.login('a', 'b');
  // @ts-expect-error a number is no text
  const name: number = user.username;
  void name;
}
void main();
