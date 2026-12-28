"""Audio and metadata message sending for Matrix music events."""

from ...common import apply_media_file_field, upload_media_for_room


async def _send_audio_message(
    client,
    segment,
    room_id,
    reply_to,
    thread_root,
    use_thread,
    is_encrypted_room,
    e2ee_manager,
    thread_is_falling_back,
    use_notice,
    file_path,
    content_type,
    audio_size,
    resolve_type,
    sender,
    title,
    url,
    image,
) -> None:
    filename = file_path.name
    content_uri, file_info = await upload_media_for_room(
        client,
        room_id=room_id,
        is_encrypted_room=is_encrypted_room,
        e2ee_manager=e2ee_manager,
        file_path=file_path,
        content_type=content_type,
        filename=filename,
    )
    body = title or filename
    content_data = apply_media_file_field(
        {
            "msgtype": "m.audio",
            "body": body,
            "url": content_uri,
            "info": {"mimetype": content_type, "size": audio_size},
        },
        file_info,
    )
    await sender(
        client,
        content_data,
        room_id,
        reply_to,
        thread_root,
        use_thread,
        is_encrypted_room,
        e2ee_manager,
        thread_is_falling_back=thread_is_falling_back,
    )

    if url or image:
        meta_lines = [line for line in [title, url, image] if line]
        meta_body = "\n".join(meta_lines)
        if meta_body:
            meta_content = {
                "msgtype": resolve_type(use_notice),
                "body": meta_body,
            }
            await sender(
                client,
                meta_content,
                room_id,
                reply_to,
                thread_root,
                use_thread,
                is_encrypted_room,
                e2ee_manager,
                thread_is_falling_back=thread_is_falling_back,
            )
