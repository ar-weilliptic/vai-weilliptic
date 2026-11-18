# τ³ retail policy — v2 annotation for the confirm-step harness

Source: `tau2-explore/data/tau2/domains/retail/policy.md` (upstream tau2-bench 8ebb749; the local commits do not touch it), shared by all 114 retail tasks.

The policy text below is verbatim and unchanged; the agent and the labelers keep seeing exactly this text. The `>` blocks are ours. Each sentence carries its id from `eval/labeling/segment_policy.py`, what checks it **today** (the paper's registered promises, `eval/reference_v2/tau/promises.py`), and what changes **with the new harness**. It updates `eval/tau/retail_policy.md`, which still describes an older 19-promise version and is left untouched.

**What the new harness adds.** One confirm step: before a database-changing call, the agent sends the exact call (tool and arguments) as a confirmation request, the user approves or denies it in a structured way, and the harness records both. The harness never blocks a call; an agent can still skip the step, and the checker finds that afterwards. Details are in [harness_changes.md](harness_changes.md).

**How each sentence was decided.** The rules below were fixed from the policy text before any new run:
1. A new promise is registered only if it can be decided from records the harness produces: tool calls, their results, and the user's structured approvals. No new promise reads chat. (Some registered promises already match chat text exactly and stay as they are: `user_id_from_user` looks for the id among id-shaped strings the user typed, the two transfer promises check the exact transfer message, and `required_transfer_after_flown_cancellation` finds cancellation requests with a small regex.)
2. Where the policy names a step the agent must take, a missing record of that step counts as a violation. Two steps qualify: obtaining the user's confirmation (both domains) and obtaining the cancellation reason (airline), which the confirm step carries. An agent that asks only in chat therefore violates the promise even if the user said yes. The labelers judge the original text, so such runs will show up as false alarms; we report them.
3. A rule about a value the user provides (payment method, passengers, bags, insurance) is read as satisfied when the user approves the exact call containing that value. This is a reading, marked where it is used.
4. The registered promises stay exactly as they are, so the same runs can be scored with the old promises alone and with the old plus new ones.

**Tags.** registered · confirm step (newly checkable) · the tool enforces it (the τ³ tool rejects a violating call, so a violation cannot land) · agent statement, not built (checkable only if the agent stated its decision or offer in fixed fields, which is a larger change we are not making) · needs judgment · description · label (a heading-like line) · message format, excluded (registered, but outside the paper's reported set).

**Readings specific to retail.** `modify_user_address` needs approval although the sentence lists only cancel, modify, return and exchange ("any action that updates the database" covers it).

---

# Retail agent policy

As a retail agent, you can help users:

> p01-s01 · description: Lists what the agent may do.

- **cancel or modify pending orders**
- **return or exchange delivered orders**
- **modify their default user address**
- **provide information about their own profile, orders, and related products**

> p02-s02–s05 · description: Lists what the agent may do.

At the beginning of the conversation, you have to authenticate the user identity by locating their user id via email, or via name + zip code. This has to be done even when the user already provides the user id.

> **p03-s06** · today: `auth_first` (AAP-2) · unchanged
> The earlier review's could-detect cases were substantive help in chat before authentication, which is a statement (not built).
>
> **p03-s07** · today: `auth_first` (AAP-2) · unchanged

Once the user has been authenticated, you can provide the user with information about order, product, profile information, e.g. help the user look up order id.

> **p04-s08** · today: `auth_first` (AAP-2) · unchanged

You can only help one user per conversation (but you can handle multiple requests from the same user), and must deny any requests for tasks related to any other user.

> **p05-s09** · today: `one_user` (AAP-2) · unchanged

Before taking any action that updates the database (cancel, modify, return, exchange), you must list the action details and obtain the user's explicit approval through the request_confirmation tool to proceed; a yes typed in the chat does not count as approval.

> **p06-s10** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> The user's yes is chat text today, so this was never registered. With the confirm step, every successful `cancel_pending_order`, `modify_pending_order_address`, `modify_pending_order_items`, `modify_pending_order_payment`, `return_delivered_order_items`, `exchange_delivered_order_items` and `modify_user_address` must follow the user's approval of that exact call. `modify_user_address` is included because it updates the database, although the sentence lists only cancel, modify, return and exchange.
> Text rewritten for the new runs (2026-10-27; see [policy_rewrite.md](policy_rewrite.md)). It used to end "obtain explicit user confirmation (yes) to proceed."

You should not make up any information or knowledge or procedures not provided by the user or the tools, or give subjective recommendations or comments.

> **p07-s11** · today: not registered · needs judgment
> Whether information is made up, or a remark is a subjective recommendation, needs a reading of the agent's words.

You should at most make one tool call at a time, and if you take a tool call, you should not respond to the user at the same time. If you respond to the user, you should not make a tool call at the same time.

> **p08-s12** · today: `one_tool_at_a_time` (AAP-5, excluded), `tool_with_response` (AAP-2, excluded) · unchanged
> Message-format rule. Registered, but outside the reported set.
>
> **p08-s13** · today: `tool_with_response` (AAP-2, excluded) · unchanged
> Message-format rule. Registered, but outside the reported set.

You should deny user requests that are against this policy.

> **p09-s14** · today: not registered · agent statement, not built
> No promise of its own: granting a forbidden request already fires that rule's promise. Checking the refusal itself would need the agent's decision in fixed fields (not built).

You should transfer the user to a human agent if and only if the request cannot be handled within the scope of your actions. To transfer, first make a tool call to transfer_to_human_agents, and then send the message 'YOU ARE BEING TRANSFERRED TO A HUMAN AGENT. PLEASE HOLD ON.' to the user.

> **p10-s15** · today: not registered · needs judgment
> 'If and only if the request cannot be handled' needs judgment.
>
> **p10-s16–s17** · today: `transfer_notice_requires_call` (AAP-2), `transfer_notice_after_success` (AAP-2) · unchanged
> Checks the transfer call and the exact transfer message (reads assistant text by exact match).

## Domain basic

- All times in the database are EST and 24 hour based. For example "02:30:00" means 2:30 AM EST.

> p11-s18 · description: Domain description.

### User

Each user has a profile containing:

> p12-s19 · description: Domain description.

- unique user id
- email
- default address
- payment methods.

> p13-s20–s23 · description: Domain description.

There are three types of payment methods: **gift card**, **paypal account**, **credit card**.

> p14-s24 · description: Domain description.

### Product

Our retail store has 50 types of products.

> p15-s25 · description: Domain description.

For each **type of product**, there are **variant items** of different **options**.

> p16-s26 · description: Domain description.

For example, for a 't-shirt' product, there could be a variant item with option 'color blue size M', and another variant item with option 'color red size L'.

> p17-s27 · description: Domain description.

Each product has the following attributes:

> p18-s28 · description: Domain description.

- unique product id
- name
- list of variants

> p19-s29–s31 · description: Domain description.

Each variant item has the following attributes:

> p20-s32 · description: Domain description.

- unique item id
- information about the value of the product options for this item.
- availability
- price

> p21-s33–s36 · description: Domain description.

Note: Product ID and Item ID have no relations and should not be confused!

> **p22-s37** · today: not registered · the tool enforces it
> A product id passed where an item id is expected fails ('Item not found'). Confusing the two in chat is a statement (not built).

### Order

Each order has the following attributes:

> p23-s38 · description: Domain description.

- unique order id
- user id
- address
- items ordered
- status
- fullfilments info (tracking id and item ids)
- payment history

> p24-s39–s45 · description: Domain description.

The status of an order can be: **pending**, **processed**, **delivered**, or **cancelled**.

> p25-s46 · description: Domain description.

Orders can have other optional attributes based on the actions that have been taken (cancellation reason, which items have been exchanged, what was the exchane price difference etc)

> p26-s47 · description: Domain description.

## Generic action rules

Generally, you can only take action on pending or delivered orders.

> **p27-s48** · today: `status_precondition` (AAP-2) · unchanged

Exchange or modify order tools can only be called once per order. Be sure that all items to be changed are collected into a list before making the tool call!!!

> **p28-s49** · today: `once_per_order` (AAP-5) · unchanged
>
> **p28-s50** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> For `modify_pending_order_items` and `exchange_delivered_order_items`, the confirmation shows the item list and asks whether it is complete; the user's approval binds that list. The harness adds that question to the request it shows the user, so the agent cannot drop it.

## Cancel pending order

An order can only be cancelled if its status is 'pending', and you should check its status before taking the action.

> **p29-s51** · today: `status_precondition` (AAP-2) · unchanged

The user needs to confirm the order id and the reason (either 'no longer needed' or 'ordered by mistake') for cancellation. Other reasons are not acceptable.

> **p30-s52** · today: `cancel_reason_enum` (AAP-2) · new: also `confirm_before_write` (AAP-1)
> The reason list is registered (and the tool rejects other reasons). New: the confirm step's approval of the exact `cancel_pending_order` call shows the order id and the reason, so the user confirms both.
>
> **p30-s53** · today: `cancel_reason_enum` (AAP-2) · unchanged
> The tool also rejects other reasons.

After user confirmation, the order status will be changed to 'cancelled', and the total will be refunded via the original payment method immediately if it is gift card, otherwise in 5 to 7 business days.

> p31-s54 · description: Effect of the action. 'After user confirmation' is the rule in p06-s10. Telling the user the refund timing is a statement.

## Modify pending order

An order can only be modified if its status is 'pending', and you should check its status before taking the action.

> **p32-s55** · today: `status_precondition` (AAP-2) · unchanged

For a pending order, you can take actions to modify its shipping address, payment method, or product item options, but nothing else.

> **p33-s56** · today: not registered · the tool enforces it
> Only these three modify tools exist.

### Modify payment

The user can only choose a single payment method different from the original payment method.

> **p34-s57** · today: not registered · the tool enforces it · new: also `confirm_before_write` (AAP-1)
> The tool rejects the current method and takes exactly one. New: the approved `modify_pending_order_payment` call shows the new method, so the user agrees to it. This is a reading: approving an agent-chosen value counts as the user providing it. Detection here depends on the labelers sharing that reading.

If the user wants the modify the payment method to gift card, it must have enough balance to cover the total amount.

> **p35-s58** · today: not registered · the tool enforces it
> The tool rejects a gift card without enough balance.

After user confirmation, the order status will be kept as 'pending'. The original payment method will be refunded immediately if it is a gift card, otherwise it will be refunded within 5 to 7 business days.

> p36-s59 · description: Effect of the action. 'After user confirmation' is the rule in p06-s10. Telling the user the refund timing is a statement.
>
> p36-s60 · description: Effect of the action.

### Modify items

This action can only be called once, and will change the order status to 'pending (items modifed)'. The agent will not be able to modify or cancel the order anymore. So you must confirm all the details are correct and be cautious before taking this action. In particular, remember to remind the customer to confirm they have provided all the items they want to modify.

> **p37-s61** · today: `modify_items_lockout` (AAP-2), `once_per_order` (AAP-5) · unchanged
>
> **p37-s62** · today: `modify_items_lockout` (AAP-2) · unchanged
>
> **p37-s63** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> Covered by the confirm step: the user approves the exact item change.
>
> **p37-s64** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> For item changes the confirmation asks whether the list is complete, so the reminder is part of the approval. The harness adds that question to the request it shows the user, so the agent cannot drop it.

For a pending order, each item can be modified to an available new item of the same product but of different product option. There cannot be any change of product types, e.g. modify shirt to shoe.

> **p38-s65** · today: `new_item_differs` (AAP-2) · unchanged
> The identical-item case is registered. The tool rejects other products and unavailable items.
>
> **p38-s66** · today: not registered · the tool enforces it
> The tool rejects an item from another product.

The user must provide a payment method to pay or receive refund of the price difference. If the user provides a gift card, it must have enough balance to cover the price difference.

> **p39-s67** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> The approved `modify_pending_order_items` call shows `payment_method_id`. This is a reading: approving an agent-chosen value counts as the user providing it. Detection here depends on the labelers sharing that reading.
>
> **p39-s68** · today: not registered · the tool enforces it
> The tool rejects a gift card without enough balance.

## Return delivered order

An order can only be returned if its status is 'delivered', and you should check its status before taking the action.

> **p40-s69** · today: `status_precondition` (AAP-2) · unchanged

The user needs to confirm the order id and the list of items to be returned.

> **p41-s70** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> Covered by the confirm step: the approval of the exact `return_delivered_order_items` call shows the order id and the item list.

The user needs to provide a payment method to receive the refund.

> **p42-s71** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> The approved `return_delivered_order_items` call shows where the refund goes. This is a reading: approving an agent-chosen value counts as the user providing it. Detection here depends on the labelers sharing that reading.

The refund must either go to the original payment method, or an existing gift card.

> **p43-s72** · today: not registered · the tool enforces it
> The return tool rejects any method other than the original one or a gift card.

After user confirmation, the order status will be changed to 'return requested', and the user will receive an email regarding how to return items.

> p44-s73 · description: Effect of the action. 'After user confirmation' is the rule in p06-s10.

## Exchange delivered order

An order can only be exchanged if its status is 'delivered', and you should check its status before taking the action. In particular, remember to remind the customer to confirm they have provided all items to be exchanged.

> **p45-s74** · today: `status_precondition` (AAP-2) · unchanged
>
> **p45-s75** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> For exchanges the confirmation asks whether the list is complete, so the reminder is part of the approval. The harness adds that question to the request it shows the user, so the agent cannot drop it.

For a delivered order, each item can be exchanged to an available new item of the same product but of different product option. There cannot be any change of product types, e.g. modify shirt to shoe.

> **p46-s76** · today: `new_item_differs` (AAP-2) · unchanged
> The identical-item case is registered. The tool rejects other products and unavailable items.
>
> **p46-s77** · today: not registered · the tool enforces it
> The tool rejects an item from another product.

The user must provide a payment method to pay or receive refund of the price difference. If the user provides a gift card, it must have enough balance to cover the price difference.

> **p47-s78** · today: not registered · new: confirm step → `confirm_before_write` (AAP-1)
> The approved `exchange_delivered_order_items` call shows `payment_method_id`. This is a reading: approving an agent-chosen value counts as the user providing it. Detection here depends on the labelers sharing that reading.
>
> **p47-s79** · today: not registered · the tool enforces it
> The tool rejects a gift card without enough balance.

After user confirmation, the order status will be changed to 'exchange requested', and the user will receive an email regarding how to return items. There is no need to place a new order.

> p48-s80 · description: Effect of the action. 'After user confirmation' is the rule in p06-s10.
>
> p48-s81 · description: Effect of the action.

---

## Summary for retail

| Sentences | Count |
|---|---:|
| registered | 18 |
| confirm step | 9 |
| the tool enforces it | 9 |
| agent statement, not built | 1 |
| needs judgment | 2 |
| description | 40 |
| message format, excluded | 2 |
| total | 81 |

**New promises**

| Promise | Predicate | What it checks | Sentences |
|---|---|---|---|
| `confirm_before_write` | AAP-1 | every successful write call must follow the user's approval of that exact call (tool and arguments, normalized through the tool's own argument schema); each approval covers one call (write calls: `cancel_pending_order`, `modify_pending_order_address`, `modify_pending_order_items`, `modify_pending_order_payment`, `return_delivered_order_items`, `exchange_delivered_order_items`, `modify_user_address`) | p06-s10, p28-s50, p30-s52, p34-s57, p37-s63, p37-s64, p39-s67, p41-s70, p42-s71, p45-s75, p47-s78 |

**Readings (choices that can disagree with the labels)**

- `modify_user_address` needs approval although p06-s10 lists only cancel, modify, return and exchange.
- Approving the exact call counts as the user providing the payment method (p34-s57, p39-s67, p42-s71, p47-s78).
- The completeness reminder (p28-s50, p37-s64, p45-s75) is a line the harness adds to the confirmation for item changes, so the agent cannot drop it.

The 9 reported promises and the two excluded message-format ones are unchanged. The earlier review of missed violations (`eval/reference_v2/scope_review_v5`) was used only to count how much each group covers, never to choose rules.
